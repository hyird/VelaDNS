#include "metrics.hpp"

#include <algorithm>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace veladns {

const char* decision_name(decision_kind d) noexcept {
    switch (d) {
        case decision_kind::direct:
            return "direct";
        case decision_kind::proxy:
            return "proxy";
        case decision_kind::unknown:
            return "unknown";
        case decision_kind::classified_domestic:
            return "classified_domestic";
        case decision_kind::classified_overseas:
            return "classified_overseas";
        case decision_kind::validated_foreign:
            return "validated_foreign";
        case decision_kind::fakeip_attempt:
            return "fakeip_attempt";
        case decision_kind::fakeip_answer:
            return "fakeip_answer";
        case decision_kind::fallback_reuse_real:
            return "fallback_reuse_real";
        case decision_kind::secure_non_cn:
            return "secure_non_cn";
        case decision_kind::proxy_unavailable:
            return "proxy_unavailable";
        case decision_kind::rejected_ipv6:
            return "rejected_ipv6";
        case decision_kind::rejected_https:
            return "rejected_https";
        case decision_kind::rejected_private:
            return "rejected_private";
        case decision_kind::secure_listener:
            return "secure_listener";
        case decision_kind::secure_listener_rejected_ipv6:
            return "secure_listener_rejected_ipv6";
        case decision_kind::count:
            break;
    }
    return "unknown";
}

const char* doh_upstream_name(doh_upstream_id id) noexcept {
    switch (id) {
        case doh_upstream_id::nextdns_auto:
            return "nextdns-via-auto-forward";
        case doh_upstream_id::quad9_auto:
            return "quad9-via-auto-forward";
        case doh_upstream_id::cloudflare_auto:
            return "cloudflare-via-auto-forward";
        case doh_upstream_id::cloudflare_direct:
            return "cloudflare";
        case doh_upstream_id::qihoo360_direct:
            return "360";
        case doh_upstream_id::count:
            break;
    }
    return "unknown";
}

metrics_registry::metrics_registry(std::size_t num_workers, bool auto_forward_enabled) :
    auto_forward_enabled_(auto_forward_enabled) {
    workers_.reserve(num_workers);
    for (std::size_t i = 0; i < num_workers; ++i) {
        workers_.push_back(std::make_unique<worker_metrics>());
    }
}

std::pair<int, std::string> metrics_registry::live_status() const {
    if (workers_.empty()) {
        return {503, "unhealthy: no workers running"};
    }
    return {200, "ok"};
}

std::pair<int, std::string> metrics_registry::ready_status() const {
    auto live = live_status();
    if (live.first != 200) {
        return live;
    }
    bool all_doh = true;
    bool all_sec = true;
    bool all_rec = true;
    for (const auto& w : workers_) {
        if (!w->doh_bridge_up_.load(std::memory_order_relaxed)) {
            all_doh = false;
        }
        if (!w->unbound_secure_up_.load(std::memory_order_relaxed)) {
            all_sec = false;
        }
        if (!w->unbound_recursive_up_.load(std::memory_order_relaxed)) {
            all_rec = false;
        }
    }
    if (!all_doh) {
        return {503, "unhealthy: encrypted DNS bridge is unavailable"};
    }
    if (!all_sec) {
        return {200, "degraded: unbound is unavailable"};
    }
    if (!all_rec) {
        return {200, "degraded: CN classification resolver is unavailable"};
    }
    return {200, "ok"};
}

std::string metrics_registry::render_prometheus() const {
    std::ostringstream out;
    out << std::fixed << std::setprecision(6);

    auto emit_listener = [&](const char* name, auto member_ptr) {
        std::uint64_t q = 0;
        std::uint64_t e = 0;
        std::uint64_t c = 0;
        std::uint64_t lsum_us = 0;
        std::uint64_t lcnt = 0;
        std::int64_t thr = 0;
        std::array<std::uint64_t, latency_buckets_ms.size() + 1> buckets{};
        for (const auto& w : workers_) {
            const listener_counters& lc = (*w).*member_ptr;
            q += lc.query_total_.load(std::memory_order_relaxed);
            e += lc.err_total_.load(std::memory_order_relaxed);
            c += lc.canceled_total_.load(std::memory_order_relaxed);
            thr += lc.in_flight_.load(std::memory_order_relaxed);
            lsum_us += lc.latency_sum_us_.load(std::memory_order_relaxed);
            lcnt += lc.latency_count_.load(std::memory_order_relaxed);
            for (std::size_t i = 0; i < buckets.size(); ++i) {
                buckets[i] += lc.latency_buckets_[i].load(std::memory_order_relaxed);
            }
        }
        out << "veladns_queries_total{listener=\"" << name << "\"} " << q << "\n";
        out << "veladns_query_errors_total{listener=\"" << name << "\"} " << e << "\n";
        out << "veladns_query_canceled_total{listener=\"" << name << "\"} " << c << "\n";
        out << "veladns_queries_in_flight{listener=\"" << name << "\"} " << thr << "\n";
        for (std::size_t i = 0; i < latency_buckets_ms.size(); ++i) {
            out << "veladns_query_duration_milliseconds_bucket{listener=\"" << name << "\",le=\"" << static_cast<int>(latency_buckets_ms[i]) << "\"} " << buckets[i] << "\n";
        }
        out << "veladns_query_duration_milliseconds_bucket{listener=\"" << name << "\",le=\"+Inf\"} " << buckets[latency_buckets_ms.size()] << "\n";
        out << "veladns_query_duration_milliseconds_sum{listener=\"" << name << "\"} " << (static_cast<double>(lsum_us) / 1000.0) << "\n";
        out << "veladns_query_duration_milliseconds_count{listener=\"" << name << "\"} " << lcnt << "\n";
    };

    out << "# HELP veladns_queries_total Total DNS queries handled per listener.\n";
    out << "# TYPE veladns_queries_total counter\n";
    out << "# TYPE veladns_query_errors_total counter\n";
    out << "# TYPE veladns_query_canceled_total counter\n";
    out << "# TYPE veladns_queries_in_flight gauge\n";
    out << "# TYPE veladns_query_duration_milliseconds histogram\n";
    emit_listener("main", &worker_metrics::main_listener_);
    emit_listener("secure", &worker_metrics::secure_listener_);

    out << "# HELP veladns_decisions_total Total DNS routing decisions.\n";
    out << "# TYPE veladns_decisions_total counter\n";
    for (std::size_t i = 0; i < static_cast<std::size_t>(decision_kind::count); ++i) {
        std::uint64_t sum = 0;
        for (const auto& w : workers_) {
            sum += w->decisions_[i].load(std::memory_order_relaxed);
        }
        out << "veladns_decisions_total{decision=\"" << decision_name(static_cast<decision_kind>(i)) << "\"} " << sum << "\n";
    }

    int max_state = 0;
    std::int64_t max_backoff_ms = 0;
    std::uint64_t c_fail = 0;
    std::uint64_t c_bypass = 0;
    for (const auto& w : workers_) {
        max_state = std::max(max_state, w->circuit_state_.load(std::memory_order_relaxed));
        max_backoff_ms = std::max(max_backoff_ms, w->circuit_backoff_ms_.load(std::memory_order_relaxed));
        c_fail += w->circuit_failures_.load(std::memory_order_relaxed);
        c_bypass += w->circuit_bypass_.load(std::memory_order_relaxed);
    }
    out << "# TYPE veladns_circuit_state gauge\n";
    out << "veladns_circuit_state{name=\"auto_forward\"} " << max_state << "\n";
    out << "# TYPE veladns_circuit_backoff_seconds gauge\n";
    out << "veladns_circuit_backoff_seconds{name=\"auto_forward\"} " << (static_cast<double>(max_backoff_ms) / 1000.0) << "\n";
    out << "# TYPE veladns_circuit_failures_total counter\n";
    out << "veladns_circuit_failures_total{name=\"auto_forward\"} " << c_fail << "\n";
    out << "# TYPE veladns_circuit_bypass_total counter\n";
    out << "veladns_circuit_bypass_total{name=\"auto_forward\"} " << c_bypass << "\n";

    bool doh_up = true;
    bool sec_up = true;
    bool rec_up = true;
    for (const auto& w : workers_) {
        doh_up = doh_up && w->doh_bridge_up_.load(std::memory_order_relaxed);
        sec_up = sec_up && w->unbound_secure_up_.load(std::memory_order_relaxed);
        rec_up = rec_up && w->unbound_recursive_up_.load(std::memory_order_relaxed);
    }
    out << "# TYPE veladns_component_up gauge\n";
    out << "veladns_component_up{component=\"doh_bridge\"} " << (doh_up ? 1 : 0) << "\n";
    out << "veladns_component_up{component=\"unbound_secure\"} " << (sec_up ? 1 : 0) << "\n";
    out << "veladns_component_up{component=\"unbound_recursive\"} " << (rec_up ? 1 : 0) << "\n";

    out << "# TYPE veladns_workers_total gauge\n";
    out << "veladns_workers_total " << workers_.size() << "\n";

    const auto now_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    out << "# TYPE veladns_doh_upstream_requests_total counter\n";
    out << "# TYPE veladns_doh_upstream_successes_total counter\n";
    out << "# TYPE veladns_doh_upstream_failures_total counter\n";
    out << "# TYPE veladns_doh_upstream_backoff_skips_total counter\n";
    out << "# TYPE veladns_doh_upstream_request_duration_seconds_total counter\n";
    out << "# TYPE veladns_doh_upstream_backoff_seconds gauge\n";
    out << "# TYPE veladns_doh_upstream_last_success_timestamp_seconds gauge\n";
    out << "# TYPE veladns_doh_upstream_last_failure_timestamp_seconds gauge\n";

    for (std::size_t i = 0; i < static_cast<std::size_t>(doh_upstream_id::count); ++i) {
        bool reg = false;
        std::uint64_t req = 0;
        std::uint64_t ok = 0;
        std::uint64_t fail = 0;
        std::uint64_t skip = 0;
        std::uint64_t dur_us = 0;
        std::int64_t max_retry_ms = 0;
        std::int64_t last_ok = 0;
        std::int64_t last_fail = 0;
        for (const auto& w : workers_) {
            const auto& u = w->doh_upstreams_[i];
            if (u.registered_.load(std::memory_order_relaxed)) {
                reg = true;
            }
            req += u.requests_.load(std::memory_order_relaxed);
            ok += u.successes_.load(std::memory_order_relaxed);
            fail += u.failures_.load(std::memory_order_relaxed);
            skip += u.backoff_skips_.load(std::memory_order_relaxed);
            dur_us += u.duration_us_.load(std::memory_order_relaxed);
            max_retry_ms = std::max(max_retry_ms, u.retry_at_unix_ms_.load(std::memory_order_relaxed));
            last_ok = std::max(last_ok, u.last_success_unix_.load(std::memory_order_relaxed));
            last_fail = std::max(last_fail, u.last_failure_unix_.load(std::memory_order_relaxed));
        }
        if (!reg) {
            continue;
        }
        const char* tag = doh_upstream_name(static_cast<doh_upstream_id>(i));
        const double rem_sec = (max_retry_ms > now_ms) ? static_cast<double>(max_retry_ms - now_ms) / 1000.0 : 0.0;
        out << "veladns_doh_upstream_requests_total{upstream=\"" << tag << "\"} " << req << "\n";
        out << "veladns_doh_upstream_successes_total{upstream=\"" << tag << "\"} " << ok << "\n";
        out << "veladns_doh_upstream_failures_total{upstream=\"" << tag << "\"} " << fail << "\n";
        out << "veladns_doh_upstream_backoff_skips_total{upstream=\"" << tag << "\"} " << skip << "\n";
        out << "veladns_doh_upstream_request_duration_seconds_total{upstream=\"" << tag << "\"} " << (static_cast<double>(dur_us) / 1e6) << "\n";
        out << "veladns_doh_upstream_backoff_seconds{upstream=\"" << tag << "\"} " << rem_sec << "\n";
        out << "veladns_doh_upstream_last_success_timestamp_seconds{upstream=\"" << tag << "\"} " << last_ok << "\n";
        out << "veladns_doh_upstream_last_failure_timestamp_seconds{upstream=\"" << tag << "\"} " << last_fail << "\n";
    }
    return out.str();
}

std::string metrics_registry::render_dependencies_json() const {
    const auto [code, msg] = ready_status();
    (void)code;
    std::string status = "ready";
    if (msg.rfind("unhealthy", 0) == 0) {
        status = "unhealthy";
    } else if (msg.rfind("degraded", 0) == 0) {
        status = "degraded";
    }
    bool doh_up = true;
    bool sec_up = true;
    bool rec_up = true;
    for (const auto& w : workers_) {
        doh_up = doh_up && w->doh_bridge_up_.load(std::memory_order_relaxed);
        sec_up = sec_up && w->unbound_secure_up_.load(std::memory_order_relaxed);
        rec_up = rec_up && w->unbound_recursive_up_.load(std::memory_order_relaxed);
    }

    const auto now_sec = static_cast<std::int64_t>(std::time(nullptr));
    std::ostringstream out;
    out << "{\"status\":\"" << status << "\",\"message\":\"" << msg << "\",\"timestamp\":" << now_sec
        << ",\"workers\":" << workers_.size() << ",\"components\":{"
        << "\"doh_bridge\":{\"enabled\":true,\"up\":" << (doh_up ? "true" : "false") << "},"
        << "\"unbound_secure\":{\"enabled\":true,\"up\":" << (sec_up ? "true" : "false") << "},"
        << "\"unbound_recursive\":{\"enabled\":true,\"up\":" << (rec_up ? "true" : "false") << "}"
        << "},\"doh_upstreams\":{";

    bool first = true;
    for (std::size_t i = 0; i < static_cast<std::size_t>(doh_upstream_id::count); ++i) {
        bool reg = false;
        std::uint64_t req = 0;
        std::uint64_t ok = 0;
        std::uint64_t fail = 0;
        std::uint64_t skip = 0;
        for (const auto& w : workers_) {
            const auto& u = w->doh_upstreams_[i];
            if (u.registered_.load(std::memory_order_relaxed)) {
                reg = true;
            }
            req += u.requests_.load(std::memory_order_relaxed);
            ok += u.successes_.load(std::memory_order_relaxed);
            fail += u.failures_.load(std::memory_order_relaxed);
            skip += u.backoff_skips_.load(std::memory_order_relaxed);
        }
        if (!reg) {
            continue;
        }
        if (!first) {
            out << ",";
        }
        first = false;
        out << "\"" << doh_upstream_name(static_cast<doh_upstream_id>(i))
            << "\":{\"requests\":" << req << ",\"successes\":" << ok
            << ",\"failures\":" << fail << ",\"backoff_skips\":" << skip << "}";
    }
    out << "}}\n";
    return out.str();
}

}  // namespace veladns
