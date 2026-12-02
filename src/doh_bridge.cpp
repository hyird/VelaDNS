#include "doh_bridge.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <array>
#include <random>
#include <utility>

#include "dns_wire.hpp"

namespace veladns {

namespace {

constexpr unsigned doh_failure_threshold = 2;

std::string ipv4_to_string(std::uint32_t host_order) {
    struct in_addr a{};
    a.s_addr = htonl(host_order);
    char buf[INET_ADDRSTRLEN]{};
    if (::inet_ntop(AF_INET, &a, buf, sizeof(buf)) != nullptr) {
        return std::string(buf);
    }
    return {};
}

bool validate_probe_response(std::span<const std::uint8_t> wire, std::string& err) {
    response_info info;
    if (!inspect_response(wire, dns_type_a, info)) {
        err = "invalid DNS response";
        return false;
    }
    if (!info.is_response_ || info.rcode_ != dns_rcode_noerror) {
        err = std::string("probe returned ") + rcode_name(info.rcode_);
        return false;
    }
    if (info.ipv4_answers_.empty()) {
        err = "probe returned no IPv4 address";
        return false;
    }
    if (!info.has_rrsig_) {
        err = "probe stripped DNSSEC signatures";
        return false;
    }
    return true;
}

}  // namespace

asio::awaitable<doh_exchange_result> execute_doh_tier(asio::io_context& io, doh_tier_spec tier, std::vector<std::uint8_t> wire_query) {
    doh_exchange_result final_res;
    if (tier.resolvers_.empty()) {
        co_return final_res;
    }

    struct state final {
        asio::io_context& io_;
        std::vector<doh_resolver_fn> resolvers_;
        std::chrono::milliseconds stagger_delay_{0};
        std::vector<std::uint8_t> wire_query_;
        bool finished_{false};
        std::size_t next_idx_{0};
        std::size_t in_flight_{0};
        doh_exchange_result winner_{};
        std::string last_err_{};
        std::vector<std::unique_ptr<asio::cancellation_signal>> signals_{};
        asio::steady_timer wakeup_;
        asio::steady_timer stagger_timer_;
        asio::steady_timer budget_timer_;

        state(asio::io_context& io_ctx, std::vector<doh_resolver_fn> res, std::chrono::milliseconds stagger, std::vector<std::uint8_t> query) :
            io_(io_ctx),
            resolvers_(std::move(res)),
            stagger_delay_(stagger),
            wire_query_(std::move(query)),
            wakeup_(io_ctx),
            stagger_timer_(io_ctx),
            budget_timer_(io_ctx) {}

        void cancel_all_attempts() noexcept {
            for (auto& sig : signals_) {
                if (sig) {
                    sig->emit(asio::cancellation_type::all);
                }
            }
        }

        void finish() noexcept {
            finished_ = true;
            stagger_timer_.cancel();
            budget_timer_.cancel();
            cancel_all_attempts();
            wakeup_.cancel();
        }

        static void launch_next(const std::shared_ptr<state>& st) {
            if (st->finished_ || st->next_idx_ >= st->resolvers_.size()) {
                return;
            }
            const std::size_t idx = st->next_idx_++;
            st->in_flight_++;
            auto sig = std::make_unique<asio::cancellation_signal>();
            auto slot = sig->slot();
            st->signals_.push_back(std::move(sig));

            asio::co_spawn(
                st->io_,
                [st, idx]() -> asio::awaitable<void> {
                auto r = co_await st->resolvers_[idx](st->wire_query_);
                st->in_flight_--;
                if (st->finished_) {
                    co_return;
                }
                if (r.ok_ && !r.response_.empty()) {
                    st->winner_ = std::move(r);
                    st->finish();
                    co_return;
                }
                if (!r.error_.empty()) {
                    st->last_err_ = r.error_;
                }
                if (st->in_flight_ == 0) {
                    st->stagger_timer_.cancel();
                    if (st->next_idx_ < st->resolvers_.size()) {
                        launch_next(st);
                    } else {
                        st->finish();
                    }
                }
                co_return;
            },
                asio::bind_cancellation_slot(slot, asio::detached));

            if (!st->finished_ && st->stagger_delay_.count() > 0 && st->next_idx_ < st->resolvers_.size()) {
                st->stagger_timer_.expires_after(st->stagger_delay_);
                st->stagger_timer_.async_wait([st](const std::error_code& ec) {
                    if (!ec && !st->finished_) {
                        launch_next(st);
                    }
                });
            }
        }
    };

    auto st = std::make_shared<state>(io, std::move(tier.resolvers_), tier.stagger_delay_, std::move(wire_query));
    st->signals_.reserve(st->resolvers_.size());
    st->wakeup_.expires_at(std::chrono::steady_clock::time_point::max());

    if (tier.budget_.count() > 0) {
        st->budget_timer_.expires_after(tier.budget_);
        st->budget_timer_.async_wait([st](const std::error_code& ec) {
            if (!ec && !st->finished_) {
                st->last_err_ = "context deadline exceeded";
                st->finish();
            }
        });
    }

    state::launch_next(st);

    if (!st->finished_) {
        std::error_code ec;
        co_await st->wakeup_.async_wait(asio::redirect_error(asio::use_awaitable, ec));
    }

    if (!st->finished_) {
        st->finish();
        final_res.canceled_ = true;
        final_res.error_ = "canceled";
        co_return final_res;
    }

    st->stagger_timer_.cancel();
    st->budget_timer_.cancel();
    if (st->winner_.ok_) {
        co_return std::move(st->winner_);
    }
    final_res.error_ = st->last_err_.empty() ? "all tier upstreams failed" : st->last_err_;
    co_return final_res;
}

asio::awaitable<doh_exchange_result> execute_doh_tiers(asio::io_context& io, std::vector<doh_tier_spec> tiers, std::vector<std::uint8_t> wire_query, std::chrono::milliseconds total_timeout) {
    doh_exchange_result out;
    const auto deadline = std::chrono::steady_clock::now() + total_timeout;

    for (const auto& tier : tiers) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            out.error_ = "context deadline exceeded";
            co_return out;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        doh_tier_spec effective = tier;
        if (effective.budget_.count() <= 0 || effective.budget_ > remaining) {
            effective.budget_ = remaining;
        }
        auto r = co_await execute_doh_tier(io, std::move(effective), wire_query);
        if (r.ok_ && !r.response_.empty()) {
            co_return r;
        }
        if (r.canceled_) {
            out.canceled_ = true;
            out.error_ = r.error_;
            co_return out;
        }
        if (!r.error_.empty()) {
            out.error_ = r.error_;
        }
    }
    if (out.error_.empty()) {
        out.error_ = "all encrypted DNS upstreams failed";
    }
    co_return out;
}

doh_upstream::doh_upstream(spec s, asio::io_context& io, curl_multi_asio& curl, tcp_dns_client* bootstrap_client, doh_upstream_counters* counters, const logger& log) :
    spec_(std::move(s)),
    tag_(doh_upstream_name(spec_.id_)),
    io_(io),
    curl_(curl),
    bootstrap_client_(bootstrap_client),
    counters_(counters),
    log_(log) {
    if (counters_ != nullptr) {
        counters_->registered_ = true;
    }
}

doh_upstream::~doh_upstream() {
    *alive_ = false;
}

std::chrono::milliseconds doh_upstream::jitter_backoff(unsigned step) {
    constexpr std::int64_t max_ms = 5 * 60 * 1000;
    std::int64_t delay = 1000;
    for (unsigned cur = 1; cur < step && delay < max_ms; ++cur) {
        delay *= 2;
        if (delay >= max_ms) {
            delay = max_ms;
            break;
        }
    }
    const std::int64_t spread = delay / 5;
    thread_local std::mt19937_64 rng(std::random_device{}());
    std::uniform_int_distribution<std::int64_t> dist(-spread, spread);
    std::int64_t jittered = delay + dist(rng);
    if (jittered < 200) {
        jittered = 200;
    }
    if (jittered > max_ms) {
        jittered = max_ms;
    }
    return std::chrono::milliseconds(jittered);
}

bool doh_upstream::acquire(permit& out_permit, clock_type::time_point now) noexcept {
    out_permit = permit{};
    if (backoff_step_ == 0) {
        return true;
    }
    if (now < retry_at_ || probing_) {
        return false;
    }
    probing_ = true;
    out_permit.probe_ = true;
    return true;
}

void doh_upstream::succeed() noexcept {
    backoff_step_ = 0;
    failures_ = 0;
    retry_at_ = clock_type::time_point{};
    probing_ = false;
}

void doh_upstream::release(permit p) noexcept {
    if (p.probe_) {
        probing_ = false;
    }
}

void doh_upstream::fail_startup(clock_type::time_point now) {
    if (backoff_step_ == 0) {
        backoff_step_ = 1;
        failures_ = doh_failure_threshold;
        probing_ = false;
        retry_at_ = now + jitter_backoff(backoff_step_);
    }
}

void doh_upstream::fail(permit p, clock_type::time_point now) {
    if (backoff_step_ == 0) {
        failures_++;
        if (failures_ < doh_failure_threshold) {
            return;
        }
        backoff_step_ = 1;
    } else if (p.probe_ && probing_) {
        backoff_step_++;
    } else {
        return;
    }
    probing_ = false;
    retry_at_ = now + jitter_backoff(backoff_step_);
}

void doh_upstream::invalidate_dial_cache() noexcept {
    cached_dial_ips_.clear();
    dial_cache_expires_ = clock_type::time_point{};
}

void doh_upstream::record_observation(bool success, bool backoff_skip, std::chrono::microseconds dur) noexcept {
    if (counters_ == nullptr) {
        return;
    }
    counters_->requests_ += 1;
    counters_->duration_us_ += static_cast<std::uint64_t>(std::max<std::int64_t>(0, dur.count()));
    const auto now_sys = std::chrono::system_clock::now();
    const auto now_sec = std::chrono::duration_cast<std::chrono::seconds>(now_sys.time_since_epoch()).count();

    if (backoff_skip) {
        counters_->backoff_skips_ += 1;
    } else if (success) {
        counters_->successes_ += 1;
        counters_->last_success_unix_ = now_sec;
    } else {
        counters_->failures_ += 1;
        counters_->last_failure_unix_ = now_sec;
    }

    std::int64_t retry_unix_ms = 0;
    if (backoff_step_ > 0) {
        const auto rem = retry_at_ - clock_type::now();
        if (rem.count() > 0) {
            retry_unix_ms = std::chrono::duration_cast<std::chrono::milliseconds>((now_sys + std::chrono::duration_cast<std::chrono::milliseconds>(rem)).time_since_epoch()).count();
        }
    }
    counters_->retry_at_unix_ms_ = retry_unix_ms;
}

asio::awaitable<std::string> doh_upstream::resolve_dial_ip() {
    if (!spec_.via_auto_forward_) {
        if (spec_.static_dial_ips_.empty()) {
            co_return std::string{};
        }
        const std::size_t idx = rr_index_++ % spec_.static_dial_ips_.size();
        co_return spec_.static_dial_ips_[idx];
    }

    const auto now = clock_type::now();
    if (!cached_dial_ips_.empty() && now < dial_cache_expires_) {
        const std::size_t idx = rr_index_++ % cached_dial_ips_.size();
        co_return cached_dial_ips_[idx];
    }
    if (bootstrap_client_ == nullptr) {
        co_return std::string{};
    }

    auto alive = alive_;
    auto query = build_query_packet(0x4242, spec_.server_name_, dns_type_a, dns_class_in, false, false, 512);
    auto tcp_res = co_await bootstrap_client_->async_exchange(std::move(query), std::chrono::milliseconds(1000));
    if (!*alive || !tcp_res.ok_) {
        co_return std::string{};
    }
    response_info info;
    if (!inspect_response(tcp_res.response_, dns_type_a, info) || info.rcode_ != dns_rcode_noerror || info.ipv4_answers_.empty()) {
        co_return std::string{};
    }
    cached_dial_ips_.clear();
    for (std::uint32_t ip : info.ipv4_answers_) {
        std::string s = ipv4_to_string(ip);
        if (!s.empty()) {
            cached_dial_ips_.push_back(std::move(s));
        }
    }
    if (cached_dial_ips_.empty()) {
        co_return std::string{};
    }
    dial_cache_expires_ = clock_type::now() + doh_dial_address_ttl;
    const std::size_t idx = rr_index_++ % cached_dial_ips_.size();
    co_return cached_dial_ips_[idx];
}

asio::awaitable<bool> doh_upstream::async_probe_startup(bool final_attempt) {
    auto alive = alive_;
    const auto started = clock_type::now();
    auto query = build_query_packet(0x1337, "dns.google.", dns_type_a, dns_class_in, true, true, 1232);
    const std::string dial_ip = co_await resolve_dial_ip();
    if (!*alive) {
        co_return false;
    }
    if (dial_ip.empty()) {
        invalidate_dial_cache();
        fail_startup();
        record_observation(false, false, std::chrono::duration_cast<std::chrono::microseconds>(clock_type::now() - started));
        if (final_attempt) {
            log_.info("encrypted upstream %s is unavailable at startup; automatic retry remains enabled (no dial ip)", tag_.c_str());
        } else {
            log_.debug("encrypted upstream %s startup probe deferred (no dial ip)", tag_.c_str());
        }
        co_return false;
    }

    const std::string connect_to = spec_.server_name_ + ":443:" + dial_ip + ":443";
    const auto http_res = co_await curl_.async_post_doh(spec_.url_, connect_to, std::move(query), std::chrono::milliseconds(1500), std::chrono::milliseconds(1500));
    if (!*alive || http_res.canceled_) {
        co_return false;
    }
    std::string verr;
    const bool valid = http_res.ok_ && http_res.http_status_ == 200 && validate_probe_response(http_res.body_, verr);
    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(clock_type::now() - started);
    if (!valid) {
        invalidate_dial_cache();
        fail_startup();
        record_observation(false, false, elapsed);
        const char* cause = !http_res.ok_ ? http_res.error_.c_str() : (http_res.http_status_ != 200 ? "non-200 HTTP" : verr.c_str());
        if (final_attempt) {
            log_.info("encrypted upstream %s is unavailable at startup; automatic retry remains enabled (%s)", tag_.c_str(), cause);
        } else {
            log_.debug("encrypted upstream %s startup probe deferred (%s)", tag_.c_str(), cause);
        }
        co_return false;
    }
    succeed();
    record_observation(true, false, elapsed);
    log_.info("encrypted upstream %s ready", tag_.c_str());
    co_return true;
}

asio::awaitable<void> doh_upstream::async_probe_half_open(permit p) {
    auto alive = alive_;
    const auto started = clock_type::now();
    auto query = build_query_packet(0x1338, "dns.google.", dns_type_a, dns_class_in, true, true, 1232);
    const std::string dial_ip = co_await resolve_dial_ip();
    if (!*alive) {
        co_return;
    }
    if (dial_ip.empty()) {
        invalidate_dial_cache();
        fail(p);
        record_observation(false, false, std::chrono::duration_cast<std::chrono::microseconds>(clock_type::now() - started));
        co_return;
    }
    const std::string connect_to = spec_.server_name_ + ":443:" + dial_ip + ":443";
    const auto http_res = co_await curl_.async_post_doh(spec_.url_, connect_to, std::move(query), std::chrono::milliseconds(1500), std::chrono::milliseconds(1500));
    if (!*alive) {
        co_return;
    }
    if (http_res.canceled_) {
        release(p);
        co_return;
    }
    std::string verr;
    const bool valid = http_res.ok_ && http_res.http_status_ == 200 && validate_probe_response(http_res.body_, verr);
    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(clock_type::now() - started);
    if (!valid) {
        invalidate_dial_cache();
        fail(p);
        record_observation(false, false, elapsed);
        co_return;
    }
    succeed();
    record_observation(true, false, elapsed);
    log_.info("encrypted upstream %s recovered", tag_.c_str());
    co_return;
}

asio::awaitable<doh_exchange_result> doh_upstream::async_exchange(std::vector<std::uint8_t> wire_query, bool allow_inline_probe) {
    doh_exchange_result out;
    const auto started = clock_type::now();

    permit p;
    if (!acquire(p, started)) {
        record_observation(false, true, std::chrono::microseconds(0));
        out.error_ = tag_ + " retry is in exponential backoff";
        co_return out;
    }
    if (p.probe_ && !allow_inline_probe) {
        asio::co_spawn(io_, async_probe_half_open(p), asio::detached);
        record_observation(false, true, std::chrono::microseconds(0));
        out.error_ = tag_ + " retry probe scheduled asynchronously";
        co_return out;
    }

    auto alive = alive_;
    const std::string dial_ip = co_await resolve_dial_ip();
    if (!*alive) {
        release(p);
        out.canceled_ = true;
        out.error_ = "canceled";
        co_return out;
    }
    if (dial_ip.empty()) {
        invalidate_dial_cache();
        fail(p);
        record_observation(false, false, std::chrono::duration_cast<std::chrono::microseconds>(clock_type::now() - started));
        out.error_ = tag_ + " resolve dial address failed";
        co_return out;
    }

    std::uint16_t orig_id = 0;
    if (wire_query.size() >= 2) {
        orig_id = static_cast<std::uint16_t>((static_cast<std::uint16_t>(wire_query[0]) << 8) | wire_query[1]);
        wire_query[0] = 0;
        wire_query[1] = 0;
    }

    const std::string connect_to = spec_.server_name_.empty() ? std::string{} : (spec_.server_name_ + ":443:" + dial_ip + ":443");
    auto http_res = co_await curl_.async_post_doh(spec_.url_, connect_to, std::move(wire_query), std::chrono::milliseconds(1500), std::chrono::milliseconds(3000));
    if (!*alive) {
        release(p);
        out.canceled_ = true;
        out.error_ = "canceled";
        co_return out;
    }
    if (http_res.canceled_) {
        release(p);
        out.canceled_ = true;
        out.error_ = "canceled";
        co_return out;
    }

    const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(clock_type::now() - started);
    if (!http_res.ok_) {
        invalidate_dial_cache();
        fail(p);
        record_observation(false, false, elapsed);
        out.error_ = tag_ + " request: " + http_res.error_;
        co_return out;
    }
    if (http_res.http_status_ != 200) {
        invalidate_dial_cache();
        fail(p);
        record_observation(false, false, elapsed);
        out.error_ = tag_ + " returned HTTP " + std::to_string(http_res.http_status_);
        co_return out;
    }
    response_info info;
    if (!inspect_response(http_res.body_, 0, info) || !info.is_response_) {
        invalidate_dial_cache();
        fail(p);
        record_observation(false, false, elapsed);
        out.error_ = tag_ + " returned invalid DNS response";
        co_return out;
    }

    rewrite_id_and_clamp_ttl(http_res.body_, orig_id);
    succeed();
    record_observation(true, false, elapsed);
    if (p.probe_) {
        log_.info("encrypted upstream %s recovered", tag_.c_str());
    }
    out.ok_ = true;
    out.response_ = std::move(http_res.body_);
    co_return out;
}

doh_bridge::doh_bridge(asio::io_context& io, const config& cfg, tcp_dns_client* bootstrap_client, metrics_registry& metrics, const logger& log) :
    io_(io),
    cfg_(cfg),
    metrics_(metrics),
    log_(log),
    curl_(io),
    udp_sock_(io),
    tcp_acceptor_(io),
    startup_retry_timer_(io) {
    if (cfg_.auto_enabled_ && bootstrap_client != nullptr) {
        doh_tier_spec auto_tier;
        auto_tier.budget_ = doh_auto_tier_budget;
        auto_tier.stagger_delay_ = doh_auto_stagger_delay;

        doh_tier_spec auto_tier_inline = auto_tier;

        std::vector<doh_upstream::spec> auto_specs = {
            {doh_upstream_id::nextdns_auto, "https://dns.nextdns.io", "dns.nextdns.io", true, {}},
            {doh_upstream_id::quad9_auto, "https://dns.quad9.net/dns-query", "dns.quad9.net", true, {}},
            {doh_upstream_id::cloudflare_auto, "https://cloudflare-dns.com/dns-query", "cloudflare-dns.com", true, {}},
        };
        for (auto& s : auto_specs) {
            const auto idx = static_cast<std::size_t>(s.id_);
            auto u = std::make_unique<doh_upstream>(std::move(s), io_, curl_, bootstrap_client, &metrics_.doh_upstreams_[idx], log_);
            doh_upstream* raw = u.get();
            upstreams_.push_back(std::move(u));
            auto_tier.resolvers_.push_back([raw](std::vector<std::uint8_t> q) -> asio::awaitable<doh_exchange_result> {
                co_return co_await raw->async_exchange(std::move(q), false);
            });
            auto_tier_inline.resolvers_.push_back([raw](std::vector<std::uint8_t> q) -> asio::awaitable<doh_exchange_result> {
                co_return co_await raw->async_exchange(std::move(q), true);
            });
        }
        tiers_.push_back(std::move(auto_tier));
        inline_probe_tiers_.push_back(std::move(auto_tier_inline));
    }

    doh_tier_spec direct_tier;
    direct_tier.budget_ = std::chrono::milliseconds(0);
    direct_tier.stagger_delay_ = doh_direct_stagger_delay;

    doh_tier_spec direct_tier_inline = direct_tier;

    std::vector<doh_upstream::spec> direct_specs = {
        {doh_upstream_id::cloudflare_direct, "https://cloudflare-dns.com/dns-query", "cloudflare-dns.com", false, {"104.16.248.249", "104.16.249.249"}},
        {doh_upstream_id::qihoo360_direct, "https://doh.360.cn/dns-query", "doh.360.cn", false, {"101.226.4.6", "218.30.118.6", "101.91.111.153", "36.99.170.86", "106.63.24.74"}},
    };
    for (auto& s : direct_specs) {
        const auto idx = static_cast<std::size_t>(s.id_);
        auto u = std::make_unique<doh_upstream>(std::move(s), io_, curl_, nullptr, &metrics_.doh_upstreams_[idx], log_);
        doh_upstream* raw = u.get();
        upstreams_.push_back(std::move(u));
        direct_tier.resolvers_.push_back([raw](std::vector<std::uint8_t> q) -> asio::awaitable<doh_exchange_result> {
            co_return co_await raw->async_exchange(std::move(q), false);
        });
        direct_tier_inline.resolvers_.push_back([raw](std::vector<std::uint8_t> q) -> asio::awaitable<doh_exchange_result> {
            co_return co_await raw->async_exchange(std::move(q), true);
        });
    }
    tiers_.push_back(std::move(direct_tier));
    inline_probe_tiers_.push_back(std::move(direct_tier_inline));
}

doh_bridge::~doh_bridge() {
    stop();
}

bool doh_bridge::bind(std::string& error) {
    std::error_code ec;
    const auto loopback = asio::ip::make_address_v4("127.0.0.1");

    for (int attempt = 0; attempt < 8; ++attempt) {
        tcp_acceptor_.close(ec);
        udp_sock_.close(ec);

        tcp_acceptor_.open(asio::ip::tcp::v4(), ec);
        if (ec) {
            error = "doh_bridge tcp open: " + ec.message();
            return false;
        }
        tcp_acceptor_.set_option(asio::ip::tcp::acceptor::reuse_address(true), ec);
        tcp_acceptor_.bind(asio::ip::tcp::endpoint(loopback, 0), ec);
        if (ec) {
            error = "doh_bridge tcp bind: " + ec.message();
            return false;
        }
        const std::uint16_t port = tcp_acceptor_.local_endpoint(ec).port();
        if (ec || port == 0) {
            continue;
        }
        tcp_acceptor_.listen(asio::socket_base::max_listen_connections, ec);
        if (ec) {
            continue;
        }

        udp_sock_.open(asio::ip::udp::v4(), ec);
        if (ec) {
            continue;
        }
        udp_sock_.bind(asio::ip::udp::endpoint(loopback, port), ec);
        if (!ec) {
            listen_port_ = port;
            break;
        }
    }

    if (listen_port_ == 0) {
        error = "doh_bridge failed to bind matching loopback TCP+UDP port";
        return false;
    }

    stopping_ = false;
    metrics_.doh_bridge_up_ = true;
    return true;
}

void doh_bridge::serve() {
    if (listen_port_ == 0 || stopping_) {
        return;
    }
    asio::co_spawn(io_, udp_loop(), asio::detached);
    asio::co_spawn(io_, tcp_accept_loop(), asio::detached);
}

asio::awaitable<void> doh_bridge::run_startup_probes() {
    if (upstreams_.empty() || stopping_) {
        co_return;
    }

    auto alive = alive_;
    auto run_wave = [this, alive](const std::vector<doh_upstream*>& targets, bool final_attempt) -> asio::awaitable<std::vector<doh_upstream*>> {
        std::vector<doh_upstream*> failed;
        if (targets.empty() || !*alive || stopping_) {
            co_return failed;
        }
        struct barrier final {
            std::size_t remaining_{0};
            asio::steady_timer done_;
            std::vector<doh_upstream*> failed_{};

            barrier(asio::io_context& io_ctx, std::size_t n) :
                remaining_(n),
                done_(io_ctx) {
                done_.expires_at(std::chrono::steady_clock::time_point::max());
            }
        };
        auto b = std::make_shared<barrier>(io_, targets.size());
        for (doh_upstream* raw : targets) {
            asio::co_spawn(
                io_,
                [raw, b, alive, final_attempt]() -> asio::awaitable<void> {
                bool ok = true;
                if (*alive) {
                    ok = co_await raw->async_probe_startup(final_attempt);
                }
                if (!ok) {
                    b->failed_.push_back(raw);
                }
                if (--b->remaining_ == 0) {
                    b->done_.cancel();
                }
                co_return;
            },
                asio::detached);
        }
        std::error_code ec;
        co_await b->done_.async_wait(asio::redirect_error(asio::use_awaitable, ec));
        co_return std::move(b->failed_);
    };

    std::vector<doh_upstream*> targets;
    targets.reserve(upstreams_.size());
    for (auto& u : upstreams_) {
        targets.push_back(u.get());
    }

    auto failed = co_await run_wave(targets, false);
    if (!*alive || stopping_ || failed.empty()) {
        co_return;
    }

    // Retry with progressive delays (2s, 4s) to absorb RouterOS/Docker veth bridge
    // link-up or Mihomo sidecar startup races without waiting for the first user query.
    constexpr std::array<std::chrono::milliseconds, 2> retry_delays = {
        std::chrono::milliseconds(2000),
        std::chrono::milliseconds(4000),
    };
    for (std::size_t i = 0; i < retry_delays.size(); ++i) {
        startup_retry_timer_.expires_after(retry_delays[i]);
        std::error_code wait_ec;
        co_await startup_retry_timer_.async_wait(asio::redirect_error(asio::use_awaitable, wait_ec));
        if (!*alive || stopping_ || wait_ec) {
            co_return;
        }

        std::vector<doh_upstream*> retry_targets;
        retry_targets.reserve(failed.size());
        for (doh_upstream* raw : failed) {
            if (raw->is_in_backoff()) {
                retry_targets.push_back(raw);
            }
        }
        if (retry_targets.empty()) {
            co_return;
        }
        const bool is_final = (i + 1 == retry_delays.size());
        failed = co_await run_wave(retry_targets, is_final);
        if (!*alive || stopping_ || failed.empty()) {
            co_return;
        }
    }
    co_return;
}

void doh_bridge::stop() noexcept {
    if (stopping_) {
        return;
    }
    *alive_ = false;
    stopping_ = true;
    metrics_.doh_bridge_up_ = false;
    startup_retry_timer_.cancel();
    std::error_code ec;
    udp_sock_.close(ec);
    tcp_acceptor_.close(ec);
    for (const auto& sock : active_tcp_sockets_) {
        close_tcp_socket(*sock);
    }
    active_tcp_sockets_.clear();
    curl_.stop();
}

void doh_bridge::warn_unavailable(const std::string& err) {
    const auto now = std::chrono::steady_clock::now();
    if (last_warn_ != std::chrono::steady_clock::time_point{} && (now - last_warn_) < std::chrono::seconds(30)) {
        return;
    }
    last_warn_ = now;
    log_.warn("all encrypted DNS upstreams failed: %s", err.c_str());
}

asio::awaitable<std::vector<std::uint8_t>> doh_bridge::handle_dns_wire(std::vector<std::uint8_t> req) {
    bool all_in_backoff = !upstreams_.empty();
    for (const auto& u : upstreams_) {
        if (!u->is_in_backoff()) {
            all_in_backoff = false;
            break;
        }
    }
    const auto& active_tiers = all_in_backoff ? inline_probe_tiers_ : tiers_;
    auto res = co_await execute_doh_tiers(io_, active_tiers, req, doh_total_timeout);
    if (res.ok_ && !res.response_.empty()) {
        co_return std::move(res.response_);
    }
    if (!res.canceled_) {
        warn_unavailable(res.error_);
    }
    parsed_query parsed;
    if (parse_query(req, parsed)) {
        co_return build_empty_reply(parsed, req, dns_rcode_servfail);
    }
    co_return std::vector<std::uint8_t>{};
}

asio::awaitable<void> doh_bridge::udp_loop() {
    auto alive = alive_;
    std::vector<std::uint8_t> buf(4096);
    asio::ip::udp::endpoint remote;
    while (*alive && !stopping_) {
        std::error_code ec;
        const std::size_t n = co_await udp_sock_.async_receive_from(asio::buffer(buf), remote, asio::redirect_error(asio::use_awaitable, ec));
        if (!*alive || ec) {
            if (!*alive || stopping_ || ec == asio::error::operation_aborted) {
                break;
            }
            continue;
        }
        if (n < 12) {
            continue;
        }
        std::vector<std::uint8_t> req(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n));
        const auto client_ep = remote;
        asio::co_spawn(
            io_,
            [this, alive, req = std::move(req), client_ep]() mutable -> asio::awaitable<void> {
            if (!*alive || stopping_) {
                co_return;
            }
            auto reply = co_await handle_dns_wire(std::move(req));
            if (*alive && !reply.empty() && !stopping_) {
                std::error_code send_ec;
                co_await udp_sock_.async_send_to(asio::buffer(reply), client_ep, asio::redirect_error(asio::use_awaitable, send_ec));
            }
            co_return;
        },
            asio::detached);
    }
    co_return;
}

asio::awaitable<void> doh_bridge::tcp_accept_loop() {
    auto alive = alive_;
    while (*alive && !stopping_) {
        std::error_code ec;
        auto sock = co_await tcp_acceptor_.async_accept(asio::redirect_error(asio::use_awaitable, ec));
        if (!*alive || ec) {
            if (!*alive || stopping_ || ec == asio::error::operation_aborted) {
                break;
            }
            continue;
        }
        auto shared_sock = std::make_shared<asio::ip::tcp::socket>(std::move(sock));
        active_tcp_sockets_.insert(shared_sock);
        asio::co_spawn(io_, handle_tcp_client(std::move(shared_sock)), asio::detached);
    }
    co_return;
}

asio::awaitable<void> doh_bridge::handle_tcp_client(std::shared_ptr<asio::ip::tcp::socket> sock) {
    auto alive = alive_;
    std::error_code ec;
    sock->set_option(asio::ip::tcp::no_delay(true), ec);
    while (*alive && !stopping_) {
        std::array<std::uint8_t, 2> len_buf{};
        co_await asio::async_read(*sock, asio::buffer(len_buf), asio::redirect_error(asio::use_awaitable, ec));
        if (!*alive || ec) {
            break;
        }
        const std::uint16_t len = static_cast<std::uint16_t>((static_cast<std::uint16_t>(len_buf[0]) << 8) | len_buf[1]);
        if (len < 12) {
            break;
        }
        std::vector<std::uint8_t> req(len);
        co_await asio::async_read(*sock, asio::buffer(req), asio::redirect_error(asio::use_awaitable, ec));
        if (!*alive || ec) {
            break;
        }

        auto reply = co_await handle_dns_wire(std::move(req));
        if (!*alive || reply.empty() || reply.size() > 65535 || stopping_) {
            break;
        }

        std::vector<std::uint8_t> framed;
        framed.reserve(2 + reply.size());
        framed.push_back(static_cast<std::uint8_t>((reply.size() >> 8) & 0xFFu));
        framed.push_back(static_cast<std::uint8_t>(reply.size() & 0xFFu));
        framed.insert(framed.end(), reply.begin(), reply.end());

        co_await asio::async_write(*sock, asio::buffer(framed), asio::redirect_error(asio::use_awaitable, ec));
        if (!*alive || ec) {
            break;
        }
    }
    close_tcp_socket(*sock);
    if (*alive) {
        active_tcp_sockets_.erase(sock);
    }
    co_return;
}

}  // namespace veladns
