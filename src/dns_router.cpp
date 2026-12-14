#include "dns_router.hpp"

#include <algorithm>
#include <functional>
#include <utility>

namespace veladns {

namespace {

constexpr auto recursive_resolve_timeout = std::chrono::milliseconds(2000);
constexpr auto secure_resolve_timeout = std::chrono::milliseconds(5000);
constexpr auto auto_forward_attempt_timeout = std::chrono::milliseconds(800);
constexpr auto auto_forward_budget = std::chrono::milliseconds(2000);
constexpr std::uint32_t fallback_real_ip_ttl = 5;
constexpr std::uint32_t hosts_reply_ttl = 60;

class in_flight_guard final {
public:
    explicit in_flight_guard(listener_counters& counters) noexcept :
        counters_(counters),
        started_(std::chrono::steady_clock::now()) {
        counters_.query_total_ += 1;
        counters_.in_flight_ += 1;
    }

    ~in_flight_guard() {
        counters_.in_flight_ -= 1;
        if (record_latency_) {
            const auto elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - started_).count();
            counters_.observe_latency_ms(static_cast<double>(elapsed_us) / 1000.0);
        }
    }

    void suppress_latency() noexcept {
        record_latency_ = false;
    }

private:
    listener_counters& counters_;
    std::chrono::steady_clock::time_point started_;
    bool record_latency_{true};
};

}  // namespace

void dns_router::resolver_channel::cancel_and_clear() noexcept {
    for (auto& [key, entry] : in_flight_) {
        entry->outcome_.canceled_ = true;
        for (const auto& w : entry->waiters_) {
            w->cancel();
        }
        entry->waiters_.clear();
    }
    in_flight_.clear();
    cache_.clear();
    client_ = nullptr;
}

dns_router::dns_router(
    asio::io_context& io,
    const config& cfg,
    static_rules rules_cfg,
    std::shared_ptr<const rule_snapshot> initial_rules,
    metrics_registry& metrics,
    const logger& log,
    bool enable_startup_probes) :
    io_(io),
    cfg_(cfg),
    static_rules_(rules_cfg),
    current_rules_(std::move(initial_rules)),
    metrics_(metrics),
    log_(log),
    enable_startup_probes_(enable_startup_probes),
    shuffle_rng_(std::random_device{}()),
    secure_channel_(true, secure_resolve_timeout),
    domestic_channel_(false, recursive_resolve_timeout) {}

dns_router::~dns_router() {
    stop();
}

void dns_router::init_auto_forward() {
    if (!cfg_.auto_enabled_) {
        return;
    }
    auto_forward_client_ = std::make_unique<tcp_dns_client>(io_, cfg_.auto_host_, cfg_.auto_port_);
    circuit_breaker::options copts;
    copts.name_ = "auto_forward";
    circuit_breaker::hooks chooks;
    chooks.on_state_ = [this](int st) {
        metrics_.circuit_state_ = st;
    };
    chooks.on_backoff_ = [this](double sec) {
        metrics_.circuit_backoff_ms_ = static_cast<std::int64_t>(sec * 1000.0);
    };
    chooks.on_failure_ = [this]() {
        metrics_.circuit_failures_ += 1;
    };
    chooks.on_bypass_ = [this]() {
        metrics_.circuit_bypass_ += 1;
    };
    auto_forward_circuit_ = std::make_unique<circuit_breaker>(std::move(copts), log_, std::move(chooks));
}

bool dns_router::init_unbound(const unbound_options& sec_opts, const unbound_options& rec_opts, std::string& error) {
    secure_unbound_ = std::make_unique<unbound_client>(io_, log_);
    if (!secure_unbound_->init(sec_opts, error)) {
        error = "secure unbound init: " + error;
        return false;
    }
    secure_channel_.client_ = secure_unbound_.get();
    metrics_.unbound_secure_up_ = true;

    recursive_unbound_ = std::make_unique<unbound_client>(io_, log_);
    std::string rec_err;
    if (!recursive_unbound_->init(rec_opts, rec_err)) {
        log_.warn("domestic resolver init failed; CN_FALLBACK=%s (%s)", cfg_.cn_fallback_ ? "yes" : "no", rec_err.c_str());
        recursive_unbound_.reset();
        domestic_channel_.client_ = nullptr;
        metrics_.unbound_recursive_up_ = false;
    } else {
        domestic_channel_.client_ = recursive_unbound_.get();
        metrics_.unbound_recursive_up_ = true;
    }
    return true;
}

bool dns_router::init(std::string& error) {
    init_auto_forward();

    doh_bridge_ = std::make_unique<doh_bridge>(io_, cfg_, auto_forward_client_.get(), metrics_, log_);
    if (!doh_bridge_->bind(error)) {
        return false;
    }

    const std::string ta_path = resolve_trust_anchor_path(cfg_);
    if (ta_path.empty()) {
        log_.warn("DNSSEC trust anchor file not found; validator running without root key");
    }

    unbound_options sec_opts;
    sec_opts.validating_ = true;
    sec_opts.verbosity_ = cfg_.unbound_verbosity_;
    sec_opts.forward_port_ = doh_bridge_->listen_port();
    sec_opts.trust_anchor_file_ = ta_path;

    unbound_options rec_opts;
    rec_opts.verbosity_ = cfg_.unbound_verbosity_;
    rec_opts.serve_expired_client_timeout_ms_ = 1200;

    return init_unbound(sec_opts, rec_opts, error);
}

bool dns_router::init_with_upstreams(
    std::uint16_t secure_forward_port,
    std::uint16_t recursive_forward_port,
    bool secure_validating,
    std::string& error,
    bool serve_expired) {
    init_auto_forward();

    unbound_options sec_opts;
    sec_opts.validating_ = secure_validating;
    sec_opts.verbosity_ = cfg_.unbound_verbosity_;
    sec_opts.forward_port_ = secure_forward_port;
    sec_opts.msg_cache_mb_ = 1;
    sec_opts.rrset_cache_mb_ = 2;
    sec_opts.key_cache_mb_ = 1;
    sec_opts.serve_expired_ = serve_expired;

    unbound_options rec_opts;
    rec_opts.validating_ = false;
    rec_opts.verbosity_ = cfg_.unbound_verbosity_;
    rec_opts.forward_port_ = recursive_forward_port;
    rec_opts.msg_cache_mb_ = 1;
    rec_opts.rrset_cache_mb_ = 2;
    rec_opts.key_cache_mb_ = 1;
    rec_opts.serve_expired_ = serve_expired;

    return init_unbound(sec_opts, rec_opts, error);
}

void dns_router::start_background_tasks() {
    if (stopping_) {
        return;
    }
    if (doh_bridge_) {
        doh_bridge_->serve();
        if (enable_startup_probes_) {
            asio::co_spawn(io_, doh_bridge_->run_startup_probes(), asio::detached);
        }
    }
}

void dns_router::stop() noexcept {
    if (stopping_) {
        return;
    }
    *alive_ = false;
    stopping_ = true;

    secure_channel_.cancel_and_clear();
    domestic_channel_.cancel_and_clear();

    if (auto_forward_client_) {
        auto_forward_client_->stop();
    }
    if (recursive_unbound_) {
        recursive_unbound_->stop();
    }
    if (secure_unbound_) {
        secure_unbound_->stop();
    }
    if (doh_bridge_) {
        doh_bridge_->stop();
    }
    metrics_.unbound_secure_up_ = false;
    metrics_.unbound_recursive_up_ = false;
}

asio::awaitable<std::vector<std::uint8_t>> dns_router::handle_dns_request(std::vector<std::uint8_t> req, bool secure_listener, bool is_udp) {
    auto& counters = secure_listener ? metrics_.secure_listener_ : metrics_.main_listener_;
    in_flight_guard guard(counters);

    parsed_query q;
    if (!parse_query(req, q)) {
        counters.err_total_ += 1;
        guard.suppress_latency();
        co_return std::vector<std::uint8_t>{};
    }

    std::vector<std::uint8_t> reply = secure_listener ? (co_await route_secure_query(q, req)) : (co_await route_main_query(q, req));

    if (!secure_listener && cfg_.shuffle_ != shuffle_mode::no && !reply.empty()) {
        shuffle_response_answers(reply, q, req, cfg_.shuffle_, shuffle_rng_);
    }

    if (is_udp && !reply.empty()) {
        const std::uint16_t max_udp = q.has_edns_ ? std::clamp<std::uint16_t>(q.edns_udp_size_, 512, 1232) : 512;
        if (reply.size() > max_udp) {
            response_info info;
            const std::uint8_t rcode = inspect_response(reply, q.qtype_, info) ? info.rcode_ : dns_rcode_noerror;
            reply = build_truncated_reply(q, req, rcode);
        }
    }
    co_return reply;
}

asio::awaitable<dns_router::resolve_outcome> dns_router::resolve_unbound(unbound_client& client, const parsed_query& q, std::span<const std::uint8_t> raw_req, std::chrono::milliseconds timeout, bool is_secure) {
    resolve_outcome out;
    auto ur = co_await client.async_resolve(q.qname_, q.qtype_, q.qclass_, timeout);
    if (ur.canceled_) {
        out.canceled_ = true;
        co_return out;
    }
    if (ur.timed_out_ || !ur.ok_) {
        co_return out;
    }

    // Strict DNSSEC fail-closed invariant: never leak answer records on bogus validation.
    if (is_secure && ur.bogus_) {
        out.ok_ = true;
        out.bogus_ = true;
        out.packet_ = build_empty_reply(q, raw_req, dns_rcode_servfail);
        (void)inspect_response(out.packet_, q.qtype_, out.info_);
        co_return out;
    }

    if (!ur.answer_packet_.empty()) {
        out.packet_ = std::move(ur.answer_packet_);
        rewrite_id_and_clamp_ttl(out.packet_, q.id_);
        normalize_reply_flags(out.packet_, q.rd());
        if (inspect_response(out.packet_, q.qtype_, out.info_)) {
            out.ok_ = true;
            co_return out;
        }
    }

    out.ok_ = true;
    out.packet_ = build_empty_reply(q, raw_req, static_cast<std::uint8_t>(ur.rcode_ & 0x0F));
    (void)inspect_response(out.packet_, q.qtype_, out.info_);
    co_return out;
}

asio::awaitable<dns_router::resolve_outcome> dns_router::resolve_channel_singleflight(resolver_channel& channel, const parsed_query& q, std::span<const std::uint8_t> raw_req) {
    const dns_lru_cache::key cache_key{q.qname_, q.qtype_, q.qclass_};

    if (auto it = channel.in_flight_.find(cache_key); it != channel.in_flight_.end()) {
        auto entry = it->second;
        auto waiter = std::make_shared<asio::steady_timer>(io_);
        waiter->expires_at(std::chrono::steady_clock::time_point::max());
        entry->waiters_.push_back(waiter);
        std::error_code ec;
        co_await waiter->async_wait(asio::redirect_error(asio::use_awaitable, ec));

        resolve_outcome res = entry->outcome_;
        if (res.ok_ && !res.packet_.empty()) {
            rewrite_id_and_clamp_ttl(res.packet_, q.id_);
            normalize_reply_flags(res.packet_, q.rd());
        }
        co_return res;
    }

    if (channel.client_ == nullptr || !channel.client_->is_ready()) {
        co_return resolve_outcome{};
    }

    auto alive = alive_;
    auto entry = std::make_shared<singleflight_entry>();
    channel.in_flight_.emplace(cache_key, entry);

    auto res = co_await resolve_unbound(*channel.client_, q, raw_req, channel.timeout_, channel.is_secure_);
    if (*alive) {
        if (!res.failed() && res.info_.has_ttl_ && res.info_.min_ttl_ > 0) {
            channel.cache_.put(cache_key, res.packet_, res.info_.min_ttl_);
        }
        channel.in_flight_.erase(cache_key);
        if (!entry->waiters_.empty()) {
            entry->outcome_ = res;
            for (const auto& w : entry->waiters_) {
                w->cancel();
            }
            entry->waiters_.clear();
        }
    }
    co_return res;
}

void dns_router::trigger_channel_prefetch(resolver_channel& channel, parsed_query q, std::vector<std::uint8_t> raw_req) {
    if (stopping_ || channel.client_ == nullptr || !channel.client_->is_ready()) {
        return;
    }
    const dns_lru_cache::key cache_key{q.qname_, q.qtype_, q.qclass_};
    if (channel.in_flight_.contains(cache_key)) {
        return;
    }
    auto alive = alive_;
    asio::co_spawn(
        io_,
        [this, &channel, alive, q = std::move(q), raw_req = std::move(raw_req)]() -> asio::awaitable<void> {
        if (!*alive || stopping_) {
            co_return;
        }
        (void)co_await resolve_channel_singleflight(channel, q, raw_req);
        co_return;
    },
        asio::detached);
}

asio::awaitable<dns_router::resolve_outcome> dns_router::resolve_channel_cached(resolver_channel& channel, const parsed_query& q, std::span<const std::uint8_t> raw_req) {
    const dns_lru_cache::key cache_key{q.qname_, q.qtype_, q.qclass_};
    bool needs_prefetch = false;
    if (auto cached = channel.cache_.get_with_prefetch(cache_key, needs_prefetch); cached.has_value()) {
        if (needs_prefetch) {
            trigger_channel_prefetch(channel, q, std::vector<std::uint8_t>(raw_req.begin(), raw_req.end()));
        }
        resolve_outcome hit;
        hit.packet_ = std::move(*cached);
        rewrite_id_and_clamp_ttl(hit.packet_, q.id_);
        normalize_reply_flags(hit.packet_, q.rd());
        if (inspect_response(hit.packet_, q.qtype_, hit.info_)) {
            hit.ok_ = true;
            co_return hit;
        }
    }

    co_return co_await resolve_channel_singleflight(channel, q, raw_req);
}

asio::awaitable<dns_router::auto_forward_outcome> dns_router::exchange_auto_forward(const parsed_query& q, std::span<const std::uint8_t> raw_req, std::chrono::milliseconds budget) {
    auto_forward_outcome out;
    if (!auto_forward_client_ || !auto_forward_circuit_) {
        co_return out;
    }

    circuit_breaker::permit permit;
    if (!auto_forward_circuit_->acquire(permit)) {
        co_return out;
    }

    const auto deadline = std::chrono::steady_clock::now() + budget;
    std::string last_cause = "auto_forward unavailable";
    std::vector<std::uint8_t> req_copy(raw_req.begin(), raw_req.end());

    for (int attempt = 0; attempt < 2; ++attempt) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            last_cause = "budget exceeded";
            break;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        const auto attempt_timeout = std::min(auto_forward_attempt_timeout, remaining);

        auto tcp_res = co_await auto_forward_client_->async_exchange(req_copy, attempt_timeout);
        if (tcp_res.canceled_ || stopping_) {
            auto_forward_circuit_->release(permit);
            out.canceled_ = true;
            co_return out;
        }
        if (tcp_res.ok_) {
            response_info info;
            if (inspect_response(tcp_res.response_, q.qtype_, info) && info.is_response_) {
                if (info.rcode_ != dns_rcode_servfail && info.rcode_ != dns_rcode_refused) {
                    auto_forward_circuit_->succeed();
                    rewrite_id_and_clamp_ttl(tcp_res.response_, q.id_);
                    normalize_reply_flags(tcp_res.response_, q.rd());
                    out.ok_ = true;
                    out.info_ = std::move(info);
                    out.packet_ = std::move(tcp_res.response_);
                    co_return out;
                }
                last_cause = std::string("upstream returned ") + rcode_name(info.rcode_);
            } else {
                last_cause = "invalid DNS response";
            }
        } else {
            last_cause = tcp_res.error_;
        }
    }

    auto_forward_circuit_->fail(permit, last_cause);
    co_return out;
}

asio::awaitable<std::vector<std::uint8_t>> dns_router::route_secure_query(const parsed_query& q, std::span<const std::uint8_t> raw_req) {
    if (q.qtype_ == dns_type_any) {
        co_return build_empty_reply(q, raw_req, dns_rcode_refused);
    }
    if (q.qtype_ == dns_type_aaaa && cfg_.ipv6_ == ipv6_mode::no) {
        metrics_.inc_decision(decision_kind::secure_listener_rejected_ipv6);
        co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
    }
    if (static_rules_.private_domains_.match(q.qname_)) {
        metrics_.inc_decision(decision_kind::secure_listener_rejected_private);
        co_return build_empty_reply(q, raw_req, dns_rcode_nxdomain);
    }
    metrics_.inc_decision(decision_kind::secure_listener);
    auto res = co_await resolve_channel_cached(secure_channel_, q, raw_req);
    if (res.ok_ && !res.packet_.empty()) {
        co_return std::move(res.packet_);
    }
    if (res.canceled_) {
        metrics_.secure_listener_.canceled_total_ += 1;
    } else {
        metrics_.secure_listener_.err_total_ += 1;
    }
    co_return build_empty_reply(q, raw_req, dns_rcode_servfail);
}

std::vector<std::uint8_t> dns_router::main_failure(const parsed_query& q, std::span<const std::uint8_t> raw_req, bool canceled) {
    if (canceled) {
        metrics_.main_listener_.canceled_total_ += 1;
    } else {
        metrics_.main_listener_.err_total_ += 1;
    }
    return build_empty_reply(q, raw_req, dns_rcode_servfail);
}

asio::awaitable<dns_router::resolve_outcome> dns_router::resolve_domestic(const parsed_query& q, std::span<const std::uint8_t> raw_req) {
    auto res = co_await resolve_channel_cached(domestic_channel_, q, raw_req);
    if (res.failed() && !res.canceled_ && cfg_.cn_fallback_) {
        res = co_await resolve_channel_cached(secure_channel_, q, raw_req);
        res.secure_fallback_ = true;
    }
    co_return res;
}

asio::awaitable<dns_router::resolve_outcome> dns_router::probe_ipv4_status(const parsed_query& q, bool use_recursive) {
    const auto req = build_query_packet(q.id_, q.qname_, dns_type_a, q.qclass_, q.edns_do_, false, q.edns_udp_size_);
    parsed_query probe;
    if (!parse_query(req, probe)) {
        co_return resolve_outcome{};
    }
    if (use_recursive) {
        co_return co_await resolve_domestic(probe, req);
    }
    co_return co_await resolve_channel_cached(secure_channel_, probe, req);
}

asio::awaitable<std::vector<std::uint8_t>> dns_router::resolve_rule(const parsed_query& q, std::span<const std::uint8_t> raw_req, decision_kind rule) {
    const bool direct = rule == decision_kind::direct;
    const bool only6 = cfg_.ipv6_ == ipv6_mode::only6 || (!direct && cfg_.ipv6_ == ipv6_mode::yes_only6);
    if (q.qtype_ == dns_type_aaaa && only6) {
        const auto probe = co_await probe_ipv4_status(q, direct);
        if (probe.failed()) {
            co_return main_failure(q, raw_req, probe.canceled_);
        }
        if (probe.has_answer()) {
            metrics_.inc_decision(decision_kind::rejected_ipv6);
            co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
        }
    }
    metrics_.inc_decision(rule);
    auto res = direct ? (co_await resolve_domestic(q, raw_req)) : (co_await resolve_channel_cached(secure_channel_, q, raw_req));
    if (!res.ok_ || (direct && res.failed())) {
        co_return main_failure(q, raw_req, res.canceled_);
    }
    if (rule == decision_kind::proxy && !res.bogus_) {
        metrics_.inc_decision(decision_kind::secure_non_cn);
    }
    co_return std::move(res.packet_);
}

asio::awaitable<std::vector<std::uint8_t>> dns_router::resolve_overseas_unknown(
    const parsed_query& q,
    std::span<const std::uint8_t> raw_req,
    std::optional<resolve_outcome> real) {
    metrics_.inc_decision(decision_kind::classified_overseas);

    if (!real && (!cfg_.auto_enabled_ || cfg_.auto_forward_check_)) {
        real = co_await resolve_channel_cached(secure_channel_, q, raw_req);
    }
    // Skipping a preflight never overrides an answer already obtained during classification.
    if (real) {
        if (!real->ok_) {
            co_return main_failure(q, raw_req, real->canceled_);
        }
        if (!cfg_.auto_enabled_ && !real->bogus_) {
            metrics_.inc_decision(decision_kind::secure_non_cn);
        }
        if (!cfg_.auto_enabled_ || !real->has_answer()) {
            co_return std::move(real->packet_);
        }
        metrics_.inc_decision(decision_kind::validated_foreign);
    }

    metrics_.inc_decision(decision_kind::fakeip_attempt);
    auto af = co_await exchange_auto_forward(q, raw_req, auto_forward_budget);
    if (af.ok_ && af.info_.rcode_ == dns_rcode_noerror && af.info_.has_wanted_answer_) {
        metrics_.inc_decision(decision_kind::fakeip_answer);
        co_return std::move(af.packet_);
    }
    if (af.canceled_) {
        co_return main_failure(q, raw_req, true);
    }
    if (!real) {
        real = co_await resolve_channel_cached(secure_channel_, q, raw_req);
        if (!real->ok_) {
            co_return main_failure(q, raw_req, real->canceled_);
        }
    }
    if (real->has_answer()) {
        metrics_.inc_decision(decision_kind::fallback_reuse_real);
        rewrite_id_and_clamp_ttl(real->packet_, q.id_, fallback_real_ip_ttl);
    }
    co_return std::move(real->packet_);
}

void dns_router::update_rules(std::shared_ptr<const rule_snapshot> snapshot) noexcept {
    current_rules_ = std::move(snapshot);
    for (auto& bucket : rule_cache_) {
        for (auto& entry : bucket.entries_) {
            entry.name_.clear();
        }
        bucket.next_ = 0;
    }
}

decision_kind dns_router::match_rule(std::string_view name) const {
    const auto& rules = current_rules_;
    if (static_rules_.private_domains_.match(name)) {
        return decision_kind::rejected_private;
    }
    if (rules && rules->realip_domains_ && rules->realip_domains_->match(name)) {
        return decision_kind::realip;
    }
    if (rules && rules->direct_domains_ && rules->direct_domains_->match(name)) {
        return decision_kind::direct;
    }
    if ((rules && rules->user_proxy_domains_ && rules->user_proxy_domains_->match(name)) || static_rules_.bundled_proxy_domains_.match(name)) {
        return decision_kind::proxy;
    }
    if (static_rules_.bundled_direct_domains_.match(name)) {
        return decision_kind::direct;
    }
    return decision_kind::unknown;
}

decision_kind dns_router::cached_rule(std::string_view name) {
    if (name.empty()) {
        return decision_kind::unknown;
    }
    auto& bucket = rule_cache_[std::hash<std::string_view>{}(name) % rule_bucket_count];
    for (const auto& entry : bucket.entries_) {
        if (entry.name_ == name) {
            return entry.rule_;
        }
    }
    const auto rule = match_rule(name);
    auto& entry = bucket.entries_[bucket.next_];
    entry.name_ = name;
    entry.rule_ = rule;
    bucket.next_ = (bucket.next_ + 1) % bucket.entries_.size();
    return rule;
}

asio::awaitable<std::vector<std::uint8_t>> dns_router::route_main_query(const parsed_query& q, std::span<const std::uint8_t> raw_req) {
    // 1. Protocol and IPv6=no pre-filter.
    if (q.qtype_ == dns_type_any) {
        co_return build_empty_reply(q, raw_req, dns_rcode_refused);
    }
    if (q.qtype_ == dns_type_https) {
        metrics_.inc_decision(decision_kind::rejected_https);
        co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
    }
    if (q.qtype_ == dns_type_aaaa && cfg_.ipv6_ == ipv6_mode::no) {
        metrics_.inc_decision(decision_kind::rejected_ipv6);
        co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
    }

    const auto& rules = current_rules_;

    // 2. User /data/hosts.txt (evaluated before private domain filter so LAN names & PTRs work).
    if (q.qclass_ == dns_class_in && rules && rules->hosts_) {
        if (q.qtype_ == dns_type_ptr) {
            if (const auto* names = rules->hosts_->find_ptr(q.qname_)) {
                metrics_.inc_decision(decision_kind::hosts);
                co_return build_ptr_reply(q, raw_req, *names, hosts_reply_ttl);
            }
        } else if (const auto* host = rules->hosts_->find_host(q.qname_)) {
            metrics_.inc_decision(decision_kind::hosts);
            if (q.qtype_ == dns_type_a && !host->ipv4_.empty()) {
                co_return build_a_reply(q, raw_req, host->ipv4_, hosts_reply_ttl);
            }
            if (q.qtype_ == dns_type_aaaa && !host->ipv6_.empty()) {
                co_return build_aaaa_reply(q, raw_req, host->ipv6_, hosts_reply_ttl);
            }
            co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
        }
    }

    // Only the name-based portion of the policy is shared across query types.
    const auto rule = cached_rule(q.qname_);
    if (rule == decision_kind::rejected_private) {
        metrics_.inc_decision(rule);
        co_return build_empty_reply(q, raw_req, dns_rcode_nxdomain);
    }
    if (rule == decision_kind::realip || rule == decision_kind::direct) {
        co_return co_await resolve_rule(q, raw_req, rule);
    }
    if (rule == decision_kind::proxy) {
        if (cfg_.auto_enabled_) {
            if (q.qtype_ == dns_type_aaaa && (cfg_.ipv6_ == ipv6_mode::only6 || cfg_.ipv6_ == ipv6_mode::yes_only6)) {
                metrics_.inc_decision(decision_kind::rejected_ipv6);
                co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
            }
            metrics_.inc_decision(decision_kind::proxy);
            const bool is_ip_query = (q.qtype_ == dns_type_a || q.qtype_ == dns_type_aaaa);
            if (is_ip_query) {
                metrics_.inc_decision(decision_kind::fakeip_attempt);
            }
            auto af = co_await exchange_auto_forward(q, raw_req, auto_forward_budget);
            if (af.ok_ && !af.packet_.empty()) {
                if (is_ip_query && af.info_.rcode_ == dns_rcode_noerror && af.info_.has_wanted_answer_) {
                    metrics_.inc_decision(decision_kind::fakeip_answer);
                }
                co_return std::move(af.packet_);
            }
            // Strict fail-closed for proxy domains when AUTO_FORWARD is enabled: never fall back to real IP.
            if (af.canceled_) {
                metrics_.main_listener_.canceled_total_ += 1;
            } else {
                metrics_.inc_decision(decision_kind::proxy_unavailable);
            }
            co_return build_empty_reply(q, raw_req, dns_rcode_servfail);
        }

        if (q.qtype_ == dns_type_aaaa && cfg_.ipv6_ == ipv6_mode::yes) {
            metrics_.inc_decision(decision_kind::rejected_ipv6);
            co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
        }
        co_return co_await resolve_rule(q, raw_req, decision_kind::proxy);
    }

    // Unknown domain: non-A/AAAA via encrypted DNSSEC; A/AAAA classified via CN CIDR.
    metrics_.inc_decision(decision_kind::unknown);
    if (q.qtype_ != dns_type_a && q.qtype_ != dns_type_aaaa) {
        auto res = co_await resolve_channel_cached(secure_channel_, q, raw_req);
        if (res.ok_ && !res.packet_.empty()) {
            co_return std::move(res.packet_);
        }
        co_return main_failure(q, raw_req, res.canceled_);
    }

    auto probe = q.qtype_ == dns_type_a ? (co_await resolve_domestic(q, raw_req)) : (co_await probe_ipv4_status(q, true));
    if (probe.failed()) {
        co_return main_failure(q, raw_req, probe.canceled_);
    }

    const auto& ips = probe.info_.ipv4_answers_;
    const bool is_domestic = std::any_of(ips.begin(), ips.end(), [this](std::uint32_t ip) {
        return static_rules_.cn_cidrs_.contains(ip);
    });
    if (is_domestic) {
        if (q.qtype_ == dns_type_aaaa && cfg_.ipv6_ == ipv6_mode::only6) {
            metrics_.inc_decision(decision_kind::rejected_ipv6);
            co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
        }
        metrics_.inc_decision(decision_kind::classified_domestic);
        if (q.qtype_ == dns_type_a) {
            co_return std::move(probe.packet_);
        }
        auto res = co_await resolve_domestic(q, raw_req);
        if (res.failed()) {
            co_return main_failure(q, raw_req, res.canceled_);
        }
        co_return std::move(res.packet_);
    }

    if (q.qtype_ == dns_type_aaaa) {
        // A validated NXDOMAIN applies to the name, unlike NODATA for just the A RRset.
        if (probe.secure_fallback_ && probe.info_.rcode_ == dns_rcode_nxdomain) {
            co_return build_empty_reply(q, raw_req, dns_rcode_nxdomain);
        }
        if ((cfg_.ipv6_ == ipv6_mode::yes && !cfg_.auto_enabled_) ||
            ((cfg_.ipv6_ == ipv6_mode::only6 || cfg_.ipv6_ == ipv6_mode::yes_only6) && !ips.empty())) {
            metrics_.inc_decision(decision_kind::rejected_ipv6);
            co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
        }
    } else if (probe.secure_fallback_) {
        co_return co_await resolve_overseas_unknown(q, raw_req, std::move(probe));
    }
    co_return co_await resolve_overseas_unknown(q, raw_req, std::nullopt);
}

}  // namespace veladns
