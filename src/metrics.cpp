#include "metrics.hpp"

#include <chrono>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace veladns {

const char* decision_name(decision_kind d) noexcept {
    switch (d) {
        case decision_kind::hosts:
            return "hosts";
        case decision_kind::direct:
            return "direct";
        case decision_kind::realip:
            return "realip";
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
        case decision_kind::secure_listener_rejected_private:
            return "secure_listener_rejected_private";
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

std::pair<int, std::string> metrics_registry::live_status() const {
    return {200, "ok"};
}

std::pair<int, std::string> metrics_registry::ready_status() const {
    if (!doh_bridge_up_) {
        return {503, "unhealthy: encrypted DNS bridge is unavailable"};
    }
    if (!unbound_secure_up_) {
        return {200, "degraded: unbound is unavailable"};
    }
    if (!unbound_recursive_up_) {
        return {200, "degraded: CN classification resolver is unavailable"};
    }
    return {200, "ok"};
}

std::string metrics_registry::render_prometheus() const {
    std::ostringstream out;
    out << std::fixed << std::setprecision(6);

    auto emit_listener = [&](const char* name, const listener_counters& lc) {
        out << "veladns_queries_total{listener=\"" << name << "\"} " << lc.query_total_ << "\n";
        out << "veladns_query_errors_total{listener=\"" << name << "\"} " << lc.err_total_ << "\n";
        out << "veladns_query_canceled_total{listener=\"" << name << "\"} " << lc.canceled_total_ << "\n";
        out << "veladns_queries_in_flight{listener=\"" << name << "\"} " << lc.in_flight_ << "\n";
        for (std::size_t i = 0; i < latency_buckets_ms.size(); ++i) {
            out << "veladns_query_duration_milliseconds_bucket{listener=\"" << name << "\",le=\"" << static_cast<int>(latency_buckets_ms[i]) << "\"} " << lc.latency_buckets_[i] << "\n";
        }
        out << "veladns_query_duration_milliseconds_bucket{listener=\"" << name << "\",le=\"+Inf\"} " << lc.latency_buckets_[latency_buckets_ms.size()] << "\n";
        out << "veladns_query_duration_milliseconds_sum{listener=\"" << name << "\"} " << (static_cast<double>(lc.latency_sum_us_) / 1000.0) << "\n";
        out << "veladns_query_duration_milliseconds_count{listener=\"" << name << "\"} " << lc.latency_count_ << "\n";
    };

    out << "# HELP veladns_queries_total Total DNS queries handled per listener.\n";
    out << "# TYPE veladns_queries_total counter\n";
    out << "# TYPE veladns_query_errors_total counter\n";
    out << "# TYPE veladns_query_canceled_total counter\n";
    out << "# TYPE veladns_queries_in_flight gauge\n";
    out << "# TYPE veladns_query_duration_milliseconds histogram\n";
    emit_listener("main", main_listener_);
    emit_listener("secure", secure_listener_);

    out << "# HELP veladns_decisions_total Total DNS routing decisions.\n";
    out << "# TYPE veladns_decisions_total counter\n";
    for (std::size_t i = 0; i < static_cast<std::size_t>(decision_kind::count); ++i) {
        out << "veladns_decisions_total{decision=\"" << decision_name(static_cast<decision_kind>(i)) << "\"} " << decisions_[i] << "\n";
    }

    out << "# TYPE veladns_circuit_state gauge\n";
    out << "veladns_circuit_state{name=\"auto_forward\"} " << circuit_state_ << "\n";
    out << "# TYPE veladns_circuit_backoff_seconds gauge\n";
    out << "veladns_circuit_backoff_seconds{name=\"auto_forward\"} " << (static_cast<double>(circuit_backoff_ms_) / 1000.0) << "\n";
    out << "# TYPE veladns_circuit_failures_total counter\n";
    out << "veladns_circuit_failures_total{name=\"auto_forward\"} " << circuit_failures_ << "\n";
    out << "# TYPE veladns_circuit_bypass_total counter\n";
    out << "veladns_circuit_bypass_total{name=\"auto_forward\"} " << circuit_bypass_ << "\n";

    out << "# TYPE veladns_component_up gauge\n";
    out << "veladns_component_up{component=\"doh_bridge\"} " << (doh_bridge_up_ ? 1 : 0) << "\n";
    out << "veladns_component_up{component=\"unbound_secure\"} " << (unbound_secure_up_ ? 1 : 0) << "\n";
    out << "veladns_component_up{component=\"unbound_recursive\"} " << (unbound_recursive_up_ ? 1 : 0) << "\n";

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
        const auto& u = doh_upstreams_[i];
        if (!u.registered_) {
            continue;
        }
        const char* tag = doh_upstream_name(static_cast<doh_upstream_id>(i));
        const double rem_sec = (u.retry_at_unix_ms_ > now_ms) ? static_cast<double>(u.retry_at_unix_ms_ - now_ms) / 1000.0 : 0.0;
        out << "veladns_doh_upstream_requests_total{upstream=\"" << tag << "\"} " << u.requests_ << "\n";
        out << "veladns_doh_upstream_successes_total{upstream=\"" << tag << "\"} " << u.successes_ << "\n";
        out << "veladns_doh_upstream_failures_total{upstream=\"" << tag << "\"} " << u.failures_ << "\n";
        out << "veladns_doh_upstream_backoff_skips_total{upstream=\"" << tag << "\"} " << u.backoff_skips_ << "\n";
        out << "veladns_doh_upstream_request_duration_seconds_total{upstream=\"" << tag << "\"} " << (static_cast<double>(u.duration_us_) / 1e6) << "\n";
        out << "veladns_doh_upstream_backoff_seconds{upstream=\"" << tag << "\"} " << rem_sec << "\n";
        out << "veladns_doh_upstream_last_success_timestamp_seconds{upstream=\"" << tag << "\"} " << u.last_success_unix_ << "\n";
        out << "veladns_doh_upstream_last_failure_timestamp_seconds{upstream=\"" << tag << "\"} " << u.last_failure_unix_ << "\n";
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

    const auto now_sec = static_cast<std::int64_t>(std::time(nullptr));
    std::ostringstream out;
    out << "{\"status\":\"" << status << "\",\"message\":\"" << msg << "\",\"timestamp\":" << now_sec
        << ",\"components\":{"
        << "\"doh_bridge\":{\"enabled\":true,\"up\":" << (doh_bridge_up_ ? "true" : "false") << "},"
        << "\"unbound_secure\":{\"enabled\":true,\"up\":" << (unbound_secure_up_ ? "true" : "false") << "},"
        << "\"unbound_recursive\":{\"enabled\":true,\"up\":" << (unbound_recursive_up_ ? "true" : "false") << "}"
        << "},\"doh_upstreams\":{";

    bool first = true;
    for (std::size_t i = 0; i < static_cast<std::size_t>(doh_upstream_id::count); ++i) {
        const auto& u = doh_upstreams_[i];
        if (!u.registered_) {
            continue;
        }
        if (!first) {
            out << ",";
        }
        first = false;
        out << "\"" << doh_upstream_name(static_cast<doh_upstream_id>(i))
            << "\":{\"requests\":" << u.requests_ << ",\"successes\":" << u.successes_
            << ",\"failures\":" << u.failures_ << ",\"backoff_skips\":" << u.backoff_skips_ << "}";
    }
    out << "}}\n";
    return out.str();
}

}  // namespace veladns
