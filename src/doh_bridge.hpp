#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <unordered_set>
#include <vector>

#include <asio.hpp>

#include "config.hpp"
#include "curl_multi_asio.hpp"
#include "logger.hpp"
#include "metrics.hpp"
#include "tcp_dns_client.hpp"

namespace veladns {

inline constexpr auto doh_total_timeout = std::chrono::milliseconds(5000);
inline constexpr auto doh_auto_tier_budget = std::chrono::milliseconds(2500);
inline constexpr auto doh_auto_stagger_delay = std::chrono::milliseconds(500);
inline constexpr auto doh_direct_stagger_delay = std::chrono::milliseconds(150);
inline constexpr auto doh_dial_address_ttl = std::chrono::seconds(60);

struct doh_exchange_result final {
    bool ok_{false};
    bool canceled_{false};
    std::string error_{};
    std::vector<std::uint8_t> response_{};
};

using doh_resolver_fn = std::function<asio::awaitable<doh_exchange_result>(std::vector<std::uint8_t>)>;

struct doh_tier_spec final {
    std::string name_{};
    std::vector<doh_resolver_fn> resolvers_{};
    std::chrono::milliseconds budget_{0};
    std::chrono::milliseconds stagger_delay_{0};
};

[[nodiscard]] asio::awaitable<doh_exchange_result> execute_doh_tier(asio::io_context& io, doh_tier_spec tier, std::vector<std::uint8_t> wire_query);
[[nodiscard]] asio::awaitable<doh_exchange_result> execute_doh_tiers(asio::io_context& io, std::vector<doh_tier_spec> tiers, std::vector<std::uint8_t> wire_query, std::chrono::milliseconds total_timeout = doh_total_timeout);

// Worker-local DoH upstream with exponential backoff, non-blocking async half-open probing,
// and fake-IP bootstrap cache for AUTO_FORWARD providers.
class doh_upstream final {
public:
    using clock_type = std::chrono::steady_clock;

    struct permit final {
        bool probe_{false};
    };

    struct spec final {
        doh_upstream_id id_{doh_upstream_id::cloudflare_direct};
        std::string url_{};
        std::string server_name_{};
        bool via_auto_forward_{false};
        std::vector<std::string> static_dial_ips_{};
    };

    doh_upstream(spec s, asio::io_context& io, curl_multi_asio& curl, tcp_dns_client* bootstrap_client, doh_upstream_counters* counters, const logger& log);
    ~doh_upstream();

    doh_upstream(const doh_upstream&) = delete;
    doh_upstream& operator=(const doh_upstream&) = delete;

    [[nodiscard]] asio::awaitable<doh_exchange_result> async_exchange(std::vector<std::uint8_t> wire_query, bool allow_inline_probe = false);
    [[nodiscard]] asio::awaitable<bool> async_probe_startup();
    asio::awaitable<void> async_probe_half_open(permit p);

    [[nodiscard]] bool acquire(permit& out_permit, clock_type::time_point now = clock_type::now()) noexcept;
    void succeed() noexcept;
    void fail(permit p, clock_type::time_point now = clock_type::now());
    void fail_startup(clock_type::time_point now = clock_type::now());
    void release(permit p) noexcept;

    [[nodiscard]] bool is_in_backoff() const noexcept {
        return backoff_step_ > 0;
    }
    [[nodiscard]] unsigned backoff_step() const noexcept {
        return backoff_step_;
    }
    [[nodiscard]] bool probing() const noexcept {
        return probing_;
    }
    [[nodiscard]] const std::string& tag() const noexcept {
        return tag_;
    }

    [[nodiscard]] static std::chrono::milliseconds jitter_backoff(unsigned step);

private:
    [[nodiscard]] asio::awaitable<std::string> resolve_dial_ip();
    void invalidate_dial_cache() noexcept;
    void record_observation(bool success, bool backoff_skip, std::chrono::microseconds dur) noexcept;

    spec spec_{};
    std::string tag_{};
    asio::io_context& io_;
    curl_multi_asio& curl_;
    tcp_dns_client* bootstrap_client_{nullptr};
    doh_upstream_counters* counters_{nullptr};
    const logger& log_;

    unsigned backoff_step_{0};
    unsigned failures_{0};
    clock_type::time_point retry_at_{};
    bool probing_{false};
    std::size_t rr_index_{0};

    std::vector<std::string> cached_dial_ips_{};
    clock_type::time_point dial_cache_expires_{};
    std::shared_ptr<bool> alive_{std::make_shared<bool>(true)};
};

// Worker-local loopback UDP+TCP DNS listener (127.0.0.1:<ephemeral>) serving the worker's
// validating libunbound context over tiered, staggered-hedging HTTP/2 DoH.
class doh_bridge final {
public:
    doh_bridge(asio::io_context& io, const config& cfg, worker_metrics& metrics, const logger& log);
    ~doh_bridge();

    doh_bridge(const doh_bridge&) = delete;
    doh_bridge& operator=(const doh_bridge&) = delete;

    // Two-phase: bind() binds loopback TCP+UDP without starting loops; serve() opens admission.
    [[nodiscard]] bool bind(std::string& error);
    void serve();
    asio::awaitable<void> run_startup_probes();
    void stop() noexcept;

    [[nodiscard]] std::uint16_t listen_port() const noexcept {
        return listen_port_;
    }
    [[nodiscard]] bool is_up() const noexcept {
        return up_;
    }

private:
    asio::awaitable<void> udp_loop();
    asio::awaitable<void> tcp_accept_loop();
    asio::awaitable<void> handle_tcp_client(std::shared_ptr<asio::ip::tcp::socket> sock);
    asio::awaitable<std::vector<std::uint8_t>> handle_dns_wire(std::vector<std::uint8_t> req);
    void warn_unavailable(const std::string& err);

    asio::io_context& io_;
    config cfg_;
    worker_metrics& metrics_;
    const logger& log_;

    curl_multi_asio curl_;
    std::unique_ptr<tcp_dns_client> bootstrap_client_{};
    std::vector<std::unique_ptr<doh_upstream>> upstreams_{};
    std::vector<doh_tier_spec> tiers_{};
    std::vector<doh_tier_spec> inline_probe_tiers_{};

    asio::ip::udp::socket udp_sock_;
    asio::ip::tcp::acceptor tcp_acceptor_;
    asio::steady_timer startup_retry_timer_;
    std::unordered_set<std::shared_ptr<asio::ip::tcp::socket>> active_tcp_sockets_{};
    std::uint16_t listen_port_{0};
    bool up_{false};
    bool stopping_{false};
    std::chrono::steady_clock::time_point last_warn_{};
    std::shared_ptr<bool> alive_{std::make_shared<bool>(true)};
};

}  // namespace veladns
