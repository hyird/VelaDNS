#include "dns_router.hpp"

#include <algorithm>
#include <utility>

namespace veladns {

namespace {

constexpr auto recursive_fallback_timeout = std::chrono::milliseconds(2000);
constexpr auto secure_resolve_timeout = std::chrono::milliseconds(5000);
constexpr auto auto_forward_attempt_timeout = std::chrono::milliseconds(800);
constexpr auto auto_forward_budget = std::chrono::milliseconds(2000);
constexpr std::uint32_t fallback_real_ip_ttl = 5;
constexpr std::uint32_t max_cache_ttl = 86400;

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

dns_router::dns_router(
    asio::io_context& io,
    const config& cfg,
    std::shared_ptr<const cidr_set> cn_cidrs,
    std::shared_ptr<const domain_matcher> private_domains,
    std::shared_ptr<const domain_matcher> bundled_proxy_domains,
    std::shared_ptr<const rule_snapshot> initial_rules,
    metrics_registry& metrics,
    const logger& log,
    bool enable_startup_probes) :
    io_(io),
    cfg_(cfg),
    cn_cidrs_(std::move(cn_cidrs)),
    private_domains_(std::move(private_domains)),
    bundled_proxy_domains_(std::move(bundled_proxy_domains)),
    current_rules_(std::move(initial_rules)),
    metrics_(metrics),
    log_(log),
    enable_startup_probes_(enable_startup_probes),
    secure_cache_(8192) {}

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
    metrics_.unbound_secure_up_ = true;

    recursive_unbound_ = std::make_unique<unbound_client>(io_, log_);
    std::string rec_err;
    if (!recursive_unbound_->init(rec_opts, rec_err)) {
        log_.warn("CN classification recursive unbound init failed; falling back to secure resolver (%s)", rec_err.c_str());
        recursive_unbound_.reset();
        metrics_.unbound_recursive_up_ = false;
    } else {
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
    sec_opts.msg_cache_mb_ = 4;
    sec_opts.rrset_cache_mb_ = 8;
    sec_opts.key_cache_mb_ = 2;

    unbound_options rec_opts;
    rec_opts.validating_ = false;
    rec_opts.verbosity_ = cfg_.unbound_verbosity_;
    rec_opts.msg_cache_mb_ = 2;
    rec_opts.rrset_cache_mb_ = 4;
    rec_opts.key_cache_mb_ = 1;

    return init_unbound(sec_opts, rec_opts, error);
}

bool dns_router::init_with_upstreams(std::uint16_t secure_forward_port, std::uint16_t recursive_forward_port, bool secure_validating, std::string& error) {
    init_auto_forward();

    unbound_options sec_opts;
    sec_opts.validating_ = secure_validating;
    sec_opts.verbosity_ = cfg_.unbound_verbosity_;
    sec_opts.forward_port_ = secure_forward_port;
    sec_opts.msg_cache_mb_ = 1;
    sec_opts.rrset_cache_mb_ = 2;
    sec_opts.key_cache_mb_ = 1;

    unbound_options rec_opts;
    rec_opts.validating_ = false;
    rec_opts.verbosity_ = cfg_.unbound_verbosity_;
    rec_opts.forward_port_ = recursive_forward_port;
    rec_opts.msg_cache_mb_ = 1;
    rec_opts.rrset_cache_mb_ = 2;
    rec_opts.key_cache_mb_ = 1;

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

    for (auto& [key, entry] : in_flight_secure_) {
        entry->outcome_.canceled_ = true;
        for (const auto& w : entry->waiters_) {
            w->cancel();
        }
        entry->waiters_.clear();
    }
    in_flight_secure_.clear();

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
    secure_cache_.clear();
}

bool dns_router::is_proxy_domain(std::string_view qname) const {
    if (current_rules_ && current_rules_->user_proxy_domains_ && current_rules_->user_proxy_domains_->match(qname)) {
        return true;
    }
    return bundled_proxy_domains_ && bundled_proxy_domains_->match(qname);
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
        out.rcode_ = dns_rcode_servfail;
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
            out.rcode_ = out.info_.rcode_;
            co_return out;
        }
    }

    out.ok_ = true;
    out.rcode_ = static_cast<std::uint8_t>(ur.rcode_ & 0x0F);
    out.packet_ = build_empty_reply(q, raw_req, out.rcode_);
    (void)inspect_response(out.packet_, q.qtype_, out.info_);
    co_return out;
}

asio::awaitable<dns_router::resolve_outcome> dns_router::resolve_secure_singleflight(const parsed_query& q, std::span<const std::uint8_t> raw_req) {
    const dns_lru_cache::key cache_key{q.qname_, q.qtype_, q.qclass_};

    if (auto it = in_flight_secure_.find(cache_key); it != in_flight_secure_.end()) {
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

    if (!secure_unbound_ || !secure_unbound_->is_ready()) {
        co_return resolve_outcome{};
    }

    auto alive = alive_;
    auto entry = std::make_shared<singleflight_entry>();
    in_flight_secure_.emplace(cache_key, entry);

    auto res = co_await resolve_unbound(*secure_unbound_, q, raw_req, secure_resolve_timeout, true);
    if (*alive) {
        if (res.ok_ && !res.bogus_ && (res.rcode_ == dns_rcode_noerror || res.rcode_ == dns_rcode_nxdomain) && res.info_.has_ttl_ && res.info_.min_ttl_ > 0) {
            const std::uint32_t ttl = std::min(res.info_.min_ttl_, max_cache_ttl);
            secure_cache_.put(cache_key, res.packet_, ttl);
        }
        entry->outcome_ = res;
        in_flight_secure_.erase(cache_key);
        for (const auto& w : entry->waiters_) {
            w->cancel();
        }
        entry->waiters_.clear();
    }
    co_return res;
}

void dns_router::trigger_background_prefetch(parsed_query q, std::vector<std::uint8_t> raw_req) {
    if (stopping_ || !secure_unbound_ || !secure_unbound_->is_ready()) {
        return;
    }
    const dns_lru_cache::key cache_key{q.qname_, q.qtype_, q.qclass_};
    if (in_flight_secure_.contains(cache_key)) {
        return;
    }
    auto alive = alive_;
    asio::co_spawn(
        io_,
        [this, alive, q = std::move(q), raw_req = std::move(raw_req)]() -> asio::awaitable<void> {
        if (!*alive || stopping_) {
            co_return;
        }
        (void)co_await resolve_secure_singleflight(q, raw_req);
        co_return;
    },
        asio::detached);
}

asio::awaitable<dns_router::resolve_outcome> dns_router::resolve_secure_cached(const parsed_query& q, std::span<const std::uint8_t> raw_req) {
    const dns_lru_cache::key cache_key{q.qname_, q.qtype_, q.qclass_};
    bool needs_prefetch = false;
    if (auto cached = secure_cache_.get_with_prefetch(cache_key, needs_prefetch); cached.has_value()) {
        if (needs_prefetch) {
            trigger_background_prefetch(q, std::vector<std::uint8_t>(raw_req.begin(), raw_req.end()));
        }
        resolve_outcome hit;
        hit.packet_ = std::move(*cached);
        rewrite_id_and_clamp_ttl(hit.packet_, q.id_);
        normalize_reply_flags(hit.packet_, q.rd());
        if (inspect_response(hit.packet_, q.qtype_, hit.info_)) {
            hit.ok_ = true;
            hit.rcode_ = hit.info_.rcode_;
            co_return hit;
        }
    }

    co_return co_await resolve_secure_singleflight(q, raw_req);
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
    if (q.qtype_ == dns_type_aaaa && cfg_.ipv6_ == ipv6_mode::no) {
        metrics_.inc_decision(decision_kind::secure_listener_rejected_ipv6);
        co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
    }
    if (q.qtype_ == dns_type_any) {
        co_return build_empty_reply(q, raw_req, dns_rcode_refused);
    }
    metrics_.inc_decision(decision_kind::secure_listener);
    auto res = co_await resolve_secure_cached(q, raw_req);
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

asio::awaitable<std::pair<bool, bool>> dns_router::probe_ipv4_status(const parsed_query& q, bool use_recursive) {
    const auto a_probe_req = build_query_packet(q.id_, q.qname_, dns_type_a, q.qclass_, q.edns_do_, false, q.edns_udp_size_);
    parsed_query a_probe_q;
    if (!parse_query(a_probe_req, a_probe_q)) {
        co_return std::pair<bool, bool>{false, false};
    }
    resolve_outcome a_probe;
    if (use_recursive && recursive_unbound_ && recursive_unbound_->is_ready()) {
        a_probe = co_await resolve_unbound(*recursive_unbound_, a_probe_q, a_probe_req, recursive_fallback_timeout, false);
    }
    if (!a_probe.ok_) {
        a_probe = co_await resolve_secure_cached(a_probe_q, a_probe_req);
    }
    const bool has_v4 = a_probe.ok_ && !a_probe.bogus_ && a_probe.rcode_ == dns_rcode_noerror && !a_probe.info_.ipv4_answers_.empty();
    bool is_cn = false;
    if (has_v4 && cn_cidrs_) {
        for (std::uint32_t ip : a_probe.info_.ipv4_answers_) {
            if (cn_cidrs_->contains(ip)) {
                is_cn = true;
                break;
            }
        }
    }
    co_return std::pair<bool, bool>{has_v4, is_cn};
}

asio::awaitable<std::vector<std::uint8_t>> dns_router::route_main_query(const parsed_query& q, std::span<const std::uint8_t> raw_req) {
    if (q.qtype_ == dns_type_aaaa && cfg_.ipv6_ == ipv6_mode::no) {
        metrics_.inc_decision(decision_kind::rejected_ipv6);
        co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
    }
    if (q.qtype_ == dns_type_https) {
        metrics_.inc_decision(decision_kind::rejected_https);
        co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
    }
    if (q.qtype_ == dns_type_any) {
        co_return build_empty_reply(q, raw_req, dns_rcode_refused);
    }
    if (private_domains_ && private_domains_->match(q.qname_)) {
        metrics_.inc_decision(decision_kind::rejected_private);
        co_return build_empty_reply(q, raw_req, dns_rcode_nxdomain);
    }

    const auto rules = current_rules_;
    if (rules && rules->direct_domains_ && rules->direct_domains_->match(q.qname_)) {
        if (q.qtype_ == dns_type_aaaa && cfg_.ipv6_ == ipv6_mode::only6) {
            const auto probe = co_await probe_ipv4_status(q, false);
            if (probe.first) {
                metrics_.inc_decision(decision_kind::rejected_ipv6);
                co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
            }
        }
        metrics_.inc_decision(decision_kind::direct);
        auto res = co_await resolve_secure_cached(q, raw_req);
        if (res.ok_ && !res.packet_.empty()) {
            co_return std::move(res.packet_);
        }
        metrics_.main_listener_.err_total_ += 1;
        co_return build_empty_reply(q, raw_req, dns_rcode_servfail);
    }

    if (is_proxy_domain(q.qname_)) {
        if (q.qtype_ == dns_type_aaaa) {
            if (cfg_.ipv6_ == ipv6_mode::yes && !cfg_.auto_enabled_) {
                metrics_.inc_decision(decision_kind::rejected_ipv6);
                co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
            }
            if (cfg_.ipv6_ == ipv6_mode::only6 || cfg_.ipv6_ == ipv6_mode::yes_only6) {
                const auto probe = co_await probe_ipv4_status(q, false);
                if (probe.first) {
                    metrics_.inc_decision(decision_kind::rejected_ipv6);
                    co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
                }
            }
        }
        metrics_.inc_decision(decision_kind::proxy);
        if (!cfg_.auto_enabled_) {
            metrics_.inc_decision(decision_kind::proxy_unavailable);
            co_return build_empty_reply(q, raw_req, dns_rcode_servfail);
        }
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
        // Strict fail-closed for proxy domains: never fall back to real IP.
        if (af.canceled_) {
            metrics_.main_listener_.canceled_total_ += 1;
        }
        co_return build_empty_reply(q, raw_req, dns_rcode_servfail);
    }

    metrics_.inc_decision(decision_kind::unknown);
    if (q.qtype_ != dns_type_a && q.qtype_ != dns_type_aaaa) {
        auto res = co_await resolve_secure_cached(q, raw_req);
        if (res.ok_ && !res.packet_.empty()) {
            co_return std::move(res.packet_);
        }
        metrics_.main_listener_.err_total_ += 1;
        co_return build_empty_reply(q, raw_req, dns_rcode_servfail);
    }

    // Unknown A/AAAA query: classify via IPv4 CN CIDR first, then resolve domestic or FakeIP overseas.
    resolve_outcome rec_res;
    resolve_outcome sec_res;
    bool used_secure_fallback = false;

    if (q.qtype_ == dns_type_a) {
        if (recursive_unbound_ && recursive_unbound_->is_ready()) {
            rec_res = co_await resolve_unbound(*recursive_unbound_, q, raw_req, recursive_fallback_timeout, false);
        }
        if (!rec_res.ok_) {
            sec_res = co_await resolve_secure_cached(q, raw_req);
            used_secure_fallback = true;
        }

        const resolve_outcome& probe = used_secure_fallback ? sec_res : rec_res;
        if (probe.ok_ && !probe.bogus_ && probe.rcode_ == dns_rcode_noerror && !probe.info_.ipv4_answers_.empty() && cn_cidrs_) {
            for (std::uint32_t ip : probe.info_.ipv4_answers_) {
                if (cn_cidrs_->contains(ip)) {
                    metrics_.inc_decision(decision_kind::classified_domestic);
                    co_return probe.packet_;
                }
            }
        }
    } else {
        const auto probe = co_await probe_ipv4_status(q, true);
        const bool has_v4 = probe.first;
        const bool is_domestic = probe.second;
        if (is_domestic) {
            if (cfg_.ipv6_ == ipv6_mode::only6) {
                metrics_.inc_decision(decision_kind::rejected_ipv6);
                co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
            }
            metrics_.inc_decision(decision_kind::classified_domestic);
            resolve_outcome dom_res;
            if (recursive_unbound_ && recursive_unbound_->is_ready()) {
                dom_res = co_await resolve_unbound(*recursive_unbound_, q, raw_req, recursive_fallback_timeout, false);
            }
            if (!dom_res.ok_) {
                dom_res = co_await resolve_secure_cached(q, raw_req);
            }
            if (dom_res.ok_ && !dom_res.packet_.empty()) {
                co_return std::move(dom_res.packet_);
            }
            if (dom_res.canceled_) {
                metrics_.main_listener_.canceled_total_ += 1;
            } else {
                metrics_.main_listener_.err_total_ += 1;
            }
            co_return build_empty_reply(q, raw_req, dns_rcode_servfail);
        }
        if ((cfg_.ipv6_ == ipv6_mode::yes && !cfg_.auto_enabled_) ||
            ((cfg_.ipv6_ == ipv6_mode::only6 || cfg_.ipv6_ == ipv6_mode::yes_only6) && has_v4)) {
            metrics_.inc_decision(decision_kind::rejected_ipv6);
            co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
        }
    }

    metrics_.inc_decision(decision_kind::classified_overseas);
    if (!used_secure_fallback) {
        sec_res = co_await resolve_secure_cached(q, raw_req);
    }
    if (!sec_res.ok_ || sec_res.packet_.empty()) {
        if (sec_res.canceled_) {
            metrics_.main_listener_.canceled_total_ += 1;
        } else {
            metrics_.main_listener_.err_total_ += 1;
        }
        co_return build_empty_reply(q, raw_req, dns_rcode_servfail);
    }
    if (sec_res.bogus_) {
        co_return std::move(sec_res.packet_);
    }
    if (!cfg_.auto_enabled_) {
        metrics_.inc_decision(decision_kind::secure_non_cn);
        co_return std::move(sec_res.packet_);
    }

    if (sec_res.rcode_ == dns_rcode_noerror && sec_res.info_.has_wanted_answer_) {
        metrics_.inc_decision(decision_kind::validated_foreign);
        metrics_.inc_decision(decision_kind::fakeip_attempt);
        auto af = co_await exchange_auto_forward(q, raw_req, auto_forward_budget);
        if (af.ok_ && af.info_.rcode_ == dns_rcode_noerror && af.info_.has_wanted_answer_) {
            metrics_.inc_decision(decision_kind::fakeip_answer);
            co_return std::move(af.packet_);
        }
        metrics_.inc_decision(decision_kind::fallback_reuse_real);
        rewrite_id_and_clamp_ttl(sec_res.packet_, q.id_, fallback_real_ip_ttl);
        co_return std::move(sec_res.packet_);
    }

    // NXDOMAIN / NODATA / SERVFAIL from validated resolver: return directly without calling Mihomo.
    co_return std::move(sec_res.packet_);
}

}  // namespace veladns
