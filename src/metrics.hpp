#pragma once

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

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
    std::atomic<std::uint64_t> query_total_{0};
    std::atomic<std::uint64_t> err_total_{0};
    std::atomic<std::uint64_t> canceled_total_{0};
    std::atomic<std::int64_t> in_flight_{0};
    std::array<std::atomic<std::uint64_t>, latency_buckets_ms.size() + 1> latency_buckets_{};
    std::atomic<std::uint64_t> latency_sum_us_{0};
    std::atomic<std::uint64_t> latency_count_{0};

    void observe_latency_ms(double ms) noexcept {
        const std::uint64_t us = ms > 0.0 ? static_cast<std::uint64_t>(ms * 1000.0) : 0;
        latency_sum_us_.fetch_add(us, std::memory_order_relaxed);
        latency_count_.fetch_add(1, std::memory_order_relaxed);
        for (std::size_t i = 0; i < latency_buckets_ms.size(); ++i) {
            if (ms <= latency_buckets_ms[i]) {
                latency_buckets_[i].fetch_add(1, std::memory_order_relaxed);
            }
        }
        latency_buckets_[latency_buckets_ms.size()].fetch_add(1, std::memory_order_relaxed);
    }
};

struct doh_upstream_counters final {
    std::atomic<bool> registered_{false};
    std::atomic<std::uint64_t> requests_{0};
    std::atomic<std::uint64_t> successes_{0};
    std::atomic<std::uint64_t> failures_{0};
    std::atomic<std::uint64_t> backoff_skips_{0};
    std::atomic<std::uint64_t> duration_us_{0};
    std::atomic<std::int64_t> retry_at_unix_ms_{0};
    std::atomic<std::int64_t> last_success_unix_{0};
    std::atomic<std::int64_t> last_failure_unix_{0};
};

// Cache-line aligned per-worker metrics block: hot path only writes its own worker slot
// with memory_order_relaxed (zero locks, zero false sharing).
struct alignas(64) worker_metrics final {
    listener_counters main_listener_{};
    listener_counters secure_listener_{};

    std::array<std::atomic<std::uint64_t>, static_cast<std::size_t>(decision_kind::count)> decisions_{};

    std::atomic<int> circuit_state_{0};
    std::atomic<std::int64_t> circuit_backoff_ms_{0};
    std::atomic<std::uint64_t> circuit_failures_{0};
    std::atomic<std::uint64_t> circuit_bypass_{0};

    std::atomic<bool> doh_bridge_up_{false};
    std::atomic<bool> unbound_secure_up_{false};
    std::atomic<bool> unbound_recursive_up_{false};

    std::array<doh_upstream_counters, static_cast<std::size_t>(doh_upstream_id::count)> doh_upstreams_{};

    void inc_decision(decision_kind d) noexcept {
        decisions_[static_cast<std::size_t>(d)].fetch_add(1, std::memory_order_relaxed);
    }
};

class metrics_registry final {
public:
    metrics_registry(std::size_t num_workers, bool auto_forward_enabled);

    [[nodiscard]] worker_metrics& worker(std::size_t index) noexcept {
        return *workers_[index];
    }

    [[nodiscard]] std::size_t worker_count() const noexcept {
        return workers_.size();
    }

    [[nodiscard]] bool auto_forward_enabled() const noexcept {
        return auto_forward_enabled_;
    }

    [[nodiscard]] std::string render_prometheus() const;
    [[nodiscard]] std::string render_dependencies_json() const;
    [[nodiscard]] std::pair<int, std::string> live_status() const;
    [[nodiscard]] std::pair<int, std::string> ready_status() const;

private:
    bool auto_forward_enabled_{false};
    std::vector<std::unique_ptr<worker_metrics>> workers_{};
};

}  // namespace veladns
