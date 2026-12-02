#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <utility>

namespace veladns {

inline constexpr std::array<double, 11> latency_buckets_ms = {
    1.0, 5.0, 10.0, 20.0, 50.0, 100.0, 200.0, 500.0, 1000.0, 2000.0, 5000.0
};

enum class decision_kind : std::size_t {
    direct = 0,
    proxy,
    unknown,
    classified_domestic,
    classified_overseas,
    validated_foreign,
    fakeip_attempt,
    fakeip_answer,
    fallback_reuse_real,
    secure_non_cn,
    proxy_unavailable,
    rejected_ipv6,
    rejected_https,
    rejected_private,
    rejected_overloaded,
    secure_listener,
    secure_listener_rejected_ipv6,
    count
};

[[nodiscard]] const char* decision_name(decision_kind d) noexcept;

enum class doh_upstream_id : std::size_t {
    nextdns_auto = 0,
    quad9_auto,
    cloudflare_auto,
    cloudflare_direct,
    qihoo360_direct,
    count
};

[[nodiscard]] const char* doh_upstream_name(doh_upstream_id id) noexcept;

struct listener_counters final {
    std::uint64_t query_total_{0};
    std::uint64_t err_total_{0};
    std::uint64_t canceled_total_{0};
    std::int64_t in_flight_{0};
    std::array<std::uint64_t, latency_buckets_ms.size() + 1> latency_buckets_{};
    std::uint64_t latency_sum_us_{0};
    std::uint64_t latency_count_{0};

    void observe_latency_ms(double ms) noexcept {
        const std::uint64_t us = ms > 0.0 ? static_cast<std::uint64_t>(ms * 1000.0) : 0;
        latency_sum_us_ += us;
        latency_count_ += 1;
        for (std::size_t i = 0; i < latency_buckets_ms.size(); ++i) {
            if (ms <= latency_buckets_ms[i]) {
                latency_buckets_[i] += 1;
            }
        }
        latency_buckets_[latency_buckets_ms.size()] += 1;
    }
};

struct doh_upstream_counters final {
    bool registered_{false};
    std::uint64_t requests_{0};
    std::uint64_t successes_{0};
    std::uint64_t failures_{0};
    std::uint64_t backoff_skips_{0};
    std::uint64_t duration_us_{0};
    std::int64_t retry_at_unix_ms_{0};
    std::int64_t last_success_unix_{0};
    std::int64_t last_failure_unix_{0};
};

// Single-threaded metrics registry owned by the main Asio reactor thread (zero locks, zero atomics).
class metrics_registry final {
public:
    explicit metrics_registry(bool auto_forward_enabled = false) noexcept :
        auto_forward_enabled_(auto_forward_enabled) {}

    [[nodiscard]] bool auto_forward_enabled() const noexcept {
        return auto_forward_enabled_;
    }

    void inc_decision(decision_kind d) noexcept {
        decisions_[static_cast<std::size_t>(d)] += 1;
    }

    [[nodiscard]] std::string render_prometheus() const;
    [[nodiscard]] std::string render_dependencies_json() const;
    [[nodiscard]] std::pair<int, std::string> live_status() const;
    [[nodiscard]] std::pair<int, std::string> ready_status() const;

    listener_counters main_listener_{};
    listener_counters secure_listener_{};

    std::array<std::uint64_t, static_cast<std::size_t>(decision_kind::count)> decisions_{};

    int circuit_state_{0};
    std::int64_t circuit_backoff_ms_{0};
    std::uint64_t circuit_failures_{0};
    std::uint64_t circuit_bypass_{0};

    bool doh_bridge_up_{false};
    bool unbound_secure_up_{false};
    bool unbound_recursive_up_{false};

    std::array<doh_upstream_counters, static_cast<std::size_t>(doh_upstream_id::count)> doh_upstreams_{};

private:
    bool auto_forward_enabled_{false};
};

}  // namespace veladns
