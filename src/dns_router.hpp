#pragma once

#include <array>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <string_view>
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

struct static_rules final {
    const cidr_set& cn_cidrs_;
    const domain_matcher& private_domains_;
    const domain_matcher& bundled_direct_domains_;
    const domain_matcher& bundled_proxy_domains_;
};

// Single-threaded DNS routing & resolution policy engine:
// - User hosts.txt (with auto reverse PTR), RFC 6761 / private PTR anti-leak protection
// - 3-tier hot-reloaded rules (realip -> direct -> proxy) + bundled CN/proxy rule sets
// - Unified domestic (recursive) & secure (DNSSEC validating) channels with LRU prefetch + Singleflight
// - Loopback HTTP/2 DoH bridge + persistent TCP AUTO_FORWARD (Mihomo) with exponential backoff circuit breaker
class dns_router final {
public:
    dns_router(
        asio::io_context& io,
        const config& cfg,
        static_rules rules_cfg,
        std::shared_ptr<const rule_snapshot> initial_rules,
        metrics_registry& metrics,
        const logger& log,
        bool enable_startup_probes = true);

    ~dns_router();

    dns_router(const dns_router&) = delete;
    dns_router& operator=(const dns_router&) = delete;

    [[nodiscard]] bool init(std::string& error);
    [[nodiscard]] bool init_with_upstreams(
        std::uint16_t secure_forward_port,
        std::uint16_t recursive_forward_port,
        bool secure_validating,
        std::string& error,
        bool serve_expired = false);
    void start_background_tasks();
    void stop() noexcept;

    void update_rules(std::shared_ptr<const rule_snapshot> snapshot) noexcept;

    [[nodiscard]] asio::awaitable<std::vector<std::uint8_t>> handle_dns_request(std::vector<std::uint8_t> req, bool secure_listener, bool is_udp);

private:
    struct resolve_outcome final {
        bool ok_{false};
        bool bogus_{false};
        bool canceled_{false};
        bool secure_fallback_{false};
        response_info info_{};
        std::vector<std::uint8_t> packet_{};

        [[nodiscard]] bool failed() const noexcept {
            return !ok_ || bogus_ || (info_.rcode_ != dns_rcode_noerror && info_.rcode_ != dns_rcode_nxdomain);
        }

        [[nodiscard]] bool has_answer() const noexcept {
            return ok_ && !bogus_ && info_.rcode_ == dns_rcode_noerror && info_.has_wanted_answer_;
        }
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

    struct resolver_channel final {
        unbound_client* client_{nullptr};
        bool is_secure_;
        std::chrono::milliseconds timeout_;
        dns_lru_cache cache_{4096};
        std::unordered_map<dns_lru_cache::key, std::shared_ptr<singleflight_entry>, dns_lru_cache::key_hash> in_flight_{};

        resolver_channel(bool is_secure, std::chrono::milliseconds timeout) :
            is_secure_(is_secure),
            timeout_(timeout) {}

        void cancel_and_clear() noexcept;
    };

    // Cache only name-based rules, never DNS answers, IPv6 decisions or CIDR classifications.
    struct rule_bucket final {
        struct entry final {
            std::string name_{};
            decision_kind rule_{decision_kind::unknown};
        };
        std::array<entry, 4> entries_{};
        std::size_t next_{};
    };

    [[nodiscard]] decision_kind match_rule(std::string_view name) const;
    [[nodiscard]] decision_kind cached_rule(std::string_view name);
    void init_auto_forward();
    [[nodiscard]] bool init_unbound(const unbound_options& sec_opts, const unbound_options& rec_opts, std::string& error);

    [[nodiscard]] std::vector<std::uint8_t> main_failure(const parsed_query& q, std::span<const std::uint8_t> raw_req, bool canceled);
    [[nodiscard]] asio::awaitable<resolve_outcome> resolve_domestic(const parsed_query& q, std::span<const std::uint8_t> raw_req);
    [[nodiscard]] asio::awaitable<resolve_outcome> probe_ipv4_status(const parsed_query& q, bool use_recursive);
    [[nodiscard]] asio::awaitable<std::vector<std::uint8_t>> resolve_rule(const parsed_query& q, std::span<const std::uint8_t> raw_req, decision_kind rule);
    [[nodiscard]] asio::awaitable<std::vector<std::uint8_t>> resolve_overseas_unknown(
        const parsed_query& q,
        std::span<const std::uint8_t> raw_req,
        std::optional<resolve_outcome> real);
    [[nodiscard]] asio::awaitable<std::vector<std::uint8_t>> route_main_query(const parsed_query& q, std::span<const std::uint8_t> raw_req);
    [[nodiscard]] asio::awaitable<std::vector<std::uint8_t>> route_secure_query(const parsed_query& q, std::span<const std::uint8_t> raw_req);

    [[nodiscard]] asio::awaitable<resolve_outcome> resolve_unbound(unbound_client& client, const parsed_query& q, std::span<const std::uint8_t> raw_req, std::chrono::milliseconds timeout, bool is_secure);
    [[nodiscard]] asio::awaitable<resolve_outcome> resolve_channel_singleflight(resolver_channel& channel, const parsed_query& q, std::span<const std::uint8_t> raw_req);
    [[nodiscard]] asio::awaitable<resolve_outcome> resolve_channel_cached(resolver_channel& channel, const parsed_query& q, std::span<const std::uint8_t> raw_req);
    void trigger_channel_prefetch(resolver_channel& channel, parsed_query q, std::vector<std::uint8_t> raw_req);
    [[nodiscard]] asio::awaitable<auto_forward_outcome> exchange_auto_forward(const parsed_query& q, std::span<const std::uint8_t> raw_req, std::chrono::milliseconds budget);

    asio::io_context& io_;
    config cfg_;
    static_rules static_rules_;
    std::shared_ptr<const rule_snapshot> current_rules_;
    static constexpr std::size_t rule_bucket_count = 1024;
    std::vector<rule_bucket> rule_cache_{rule_bucket_count};
    metrics_registry& metrics_;
    const logger& log_;
    bool enable_startup_probes_{true};
    bool stopping_{false};
    std::mt19937_64 shuffle_rng_;

    std::unique_ptr<doh_bridge> doh_bridge_{};
    std::unique_ptr<unbound_client> secure_unbound_{};
    std::unique_ptr<unbound_client> recursive_unbound_{};
    std::unique_ptr<tcp_dns_client> auto_forward_client_{};
    std::unique_ptr<circuit_breaker> auto_forward_circuit_{};

    resolver_channel secure_channel_;
    resolver_channel domestic_channel_;
    std::shared_ptr<bool> alive_{std::make_shared<bool>(true)};
};

}  // namespace veladns
