#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include <asio.hpp>

#include "cidr_set.hpp"
#include "circuit_breaker.hpp"
#include "config.hpp"
#include "dns_wire.hpp"
#include "doh_bridge.hpp"
#include "domain_rules.hpp"
#include "logger.hpp"
#include "lru_cache.hpp"
#include "metrics.hpp"
#include "tcp_dns_client.hpp"
#include "unbound_client.hpp"

namespace veladns {

// Single-threaded DNS routing & resolution policy engine:
// - Split bundled (read-only) vs user (hot-reloaded) domain rules
// - Validating + recursive libunbound contexts + loopback HTTP/2 DoH bridge
// - TTL-aware LRU cache with background 10%-TTL prefetch
// - Singleflight in-flight deduplication for cold secure lookups
// - Persistent TCP AUTO_FORWARD (Mihomo) with exponential backoff circuit breaker
class dns_router final {
public:
    dns_router(
        asio::io_context& io,
        const config& cfg,
        std::shared_ptr<const cidr_set> cn_cidrs,
        std::shared_ptr<const domain_matcher> private_domains,
        std::shared_ptr<const domain_matcher> bundled_proxy_domains,
        std::shared_ptr<const rule_snapshot> initial_rules,
        metrics_registry& metrics,
        const logger& log,
        bool enable_startup_probes = true);

    ~dns_router();

    dns_router(const dns_router&) = delete;
    dns_router& operator=(const dns_router&) = delete;

    [[nodiscard]] bool init(std::string& error);
    [[nodiscard]] bool init_with_upstreams(std::uint16_t secure_forward_port, std::uint16_t recursive_forward_port, bool secure_validating, std::string& error);
    void start_background_tasks();
    void stop() noexcept;

    void update_rules(std::shared_ptr<const rule_snapshot> snapshot) noexcept {
        current_rules_ = std::move(snapshot);
    }

    [[nodiscard]] asio::awaitable<std::vector<std::uint8_t>> handle_dns_request(std::vector<std::uint8_t> req, bool secure_listener, bool is_udp);

private:
    struct resolve_outcome final {
        bool ok_{false};
        bool bogus_{false};
        bool canceled_{false};
        std::uint8_t rcode_{dns_rcode_servfail};
        response_info info_{};
        std::vector<std::uint8_t> packet_{};
    };

    struct auto_forward_outcome final {
        bool ok_{false};
        bool canceled_{false};
        response_info info_{};
        std::vector<std::uint8_t> packet_{};
    };

    struct singleflight_entry final {
        resolve_outcome outcome_{};
        std::vector<std::shared_ptr<asio::steady_timer>> waiters_{};
    };

    void init_auto_forward();
    [[nodiscard]] bool init_unbound(const unbound_options& sec_opts, const unbound_options& rec_opts, std::string& error);

    [[nodiscard]] bool is_proxy_domain(std::string_view qname) const;
    [[nodiscard]] asio::awaitable<std::pair<bool, bool>> probe_ipv4_status(const parsed_query& q, bool use_recursive);
    [[nodiscard]] asio::awaitable<std::vector<std::uint8_t>> route_main_query(const parsed_query& q, std::span<const std::uint8_t> raw_req);
    [[nodiscard]] asio::awaitable<std::vector<std::uint8_t>> route_secure_query(const parsed_query& q, std::span<const std::uint8_t> raw_req);

    [[nodiscard]] asio::awaitable<resolve_outcome> resolve_unbound(unbound_client& client, const parsed_query& q, std::span<const std::uint8_t> raw_req, std::chrono::milliseconds timeout, bool is_secure);
    [[nodiscard]] asio::awaitable<resolve_outcome> resolve_secure_singleflight(const parsed_query& q, std::span<const std::uint8_t> raw_req);
    [[nodiscard]] asio::awaitable<resolve_outcome> resolve_secure_cached(const parsed_query& q, std::span<const std::uint8_t> raw_req);
    void trigger_background_prefetch(parsed_query q, std::vector<std::uint8_t> raw_req);
    [[nodiscard]] asio::awaitable<auto_forward_outcome> exchange_auto_forward(const parsed_query& q, std::span<const std::uint8_t> raw_req, std::chrono::milliseconds budget);

    asio::io_context& io_;
    config cfg_;
    std::shared_ptr<const cidr_set> cn_cidrs_;
    std::shared_ptr<const domain_matcher> private_domains_;
    std::shared_ptr<const domain_matcher> bundled_proxy_domains_;
    std::shared_ptr<const rule_snapshot> current_rules_;
    metrics_registry& metrics_;
    const logger& log_;
    bool enable_startup_probes_{true};
    bool stopping_{false};

    std::unique_ptr<doh_bridge> doh_bridge_{};
    std::unique_ptr<unbound_client> secure_unbound_{};
    std::unique_ptr<unbound_client> recursive_unbound_{};
    std::unique_ptr<tcp_dns_client> auto_forward_client_{};
    std::unique_ptr<circuit_breaker> auto_forward_circuit_{};

    dns_lru_cache secure_cache_;
    std::unordered_map<dns_lru_cache::key, std::shared_ptr<singleflight_entry>, dns_lru_cache::key_hash> in_flight_secure_{};
    std::shared_ptr<bool> alive_{std::make_shared<bool>(true)};
};

}  // namespace veladns
