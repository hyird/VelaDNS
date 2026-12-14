#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

#include "metrics.hpp"

namespace veladns {

inline constexpr std::size_t max_admin_http_head_bytes = 8192;

enum class http_parse_status : std::uint8_t { need_input,
    complete,
    bad_request,
    header_too_large };

struct http_request_head final {
    std::string method_{};
    std::string target_{};
    std::string path_{};
};

// Pure Sans-I/O HTTP/1.1 request-head parser (RFC 9112): rejects bare LF, NUL, and oversize heads.
[[nodiscard]] http_parse_status parse_http_request_head(std::string_view buffer, http_request_head& out);

[[nodiscard]] std::string build_http_response(int status_code, std::string_view content_type, std::string_view body, bool head_only = false, std::string_view extra_headers = {});

// Dispatches /metrics, /livez, /readyz, and /dependencies for the admin HTTP listener.
[[nodiscard]] std::string dispatch_admin_http(const http_request_head& req, const metrics_registry& metrics);

}  // namespace veladns
