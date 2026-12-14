#include "http_admin.hpp"

#include <sstream>

namespace veladns {

namespace {

const char* reason_phrase(int status_code) noexcept {
    switch (status_code) {
        case 200:
            return "OK";
        case 400:
            return "Bad Request";
        case 404:
            return "Not Found";
        case 405:
            return "Method Not Allowed";
        case 431:
            return "Request Header Fields Too Large";
        case 503:
            return "Service Unavailable";
        default:
            return "Internal Server Error";
    }
}

bool is_valid_token_char(unsigned char ch) noexcept {
    return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
        ch == '!' || ch == '#' || ch == '$' || ch == '%' || ch == '&' || ch == '\'' ||
        ch == '*' || ch == '+' || ch == '-' || ch == '.' || ch == '^' || ch == '_' ||
        ch == '`' || ch == '|' || ch == '~';
}

}  // namespace

http_parse_status parse_http_request_head(std::string_view buffer, http_request_head& out) {
    const std::size_t scan_limit = buffer.size() < max_admin_http_head_bytes ? buffer.size() : max_admin_http_head_bytes;
    std::size_t head_end = std::string_view::npos;

    for (std::size_t i = 0; i < scan_limit; ++i) {
        const char ch = buffer[i];
        if (ch == '\0') {
            return http_parse_status::bad_request;
        }
        if (ch == '\n') {
            // RFC 9112 §2.2: reject bare LF without preceding CR.
            if (i == 0 || buffer[i - 1] != '\r') {
                return http_parse_status::bad_request;
            }
            if (i >= 3 && buffer[i - 3] == '\r' && buffer[i - 2] == '\n') {
                head_end = i + 1;
                break;
            }
        }
    }

    if (head_end == std::string_view::npos) {
        if (buffer.size() > max_admin_http_head_bytes) {
            return http_parse_status::header_too_large;
        }
        return http_parse_status::need_input;
    }

    const std::string_view head = buffer.substr(0, head_end);
    const std::size_t line_end = head.find("\r\n");
    if (line_end == std::string_view::npos || line_end == 0) {
        return http_parse_status::bad_request;
    }
    const std::string_view req_line = head.substr(0, line_end);
    const std::size_t sp1 = req_line.find(' ');
    if (sp1 == std::string_view::npos || sp1 == 0) {
        return http_parse_status::bad_request;
    }
    const std::size_t sp2 = req_line.find(' ', sp1 + 1);
    if (sp2 == std::string_view::npos || sp2 == sp1 + 1) {
        return http_parse_status::bad_request;
    }
    if (req_line.find(' ', sp2 + 1) != std::string_view::npos) {
        return http_parse_status::bad_request;
    }

    const std::string_view method = req_line.substr(0, sp1);
    const std::string_view target = req_line.substr(sp1 + 1, sp2 - sp1 - 1);
    const std::string_view version = req_line.substr(sp2 + 1);

    for (unsigned char ch : method) {
        if (!is_valid_token_char(ch)) {
            return http_parse_status::bad_request;
        }
    }
    if (target.empty() || target.front() != '/') {
        return http_parse_status::bad_request;
    }
    for (unsigned char ch : target) {
        if (ch <= 0x20 || ch >= 0x7F) {
            return http_parse_status::bad_request;
        }
    }
    if (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return http_parse_status::bad_request;
    }

    const std::size_t qpos = target.find('?');
    const std::string_view path = (qpos == std::string_view::npos) ? target : target.substr(0, qpos);

    out.method_ = std::string(method);
    out.target_ = std::string(target);
    out.path_ = std::string(path);
    return http_parse_status::complete;
}

std::string build_http_response(int status_code, std::string_view content_type, std::string_view body, bool head_only, std::string_view extra_headers) {
    std::ostringstream out;
    out << "HTTP/1.1 " << status_code << ' ' << reason_phrase(status_code) << "\r\n"
        << "Content-Type: " << content_type << "\r\n"
        << "Content-Length: " << body.size() << "\r\n"
        << "Cache-Control: no-store\r\n"
        << "Connection: close\r\n";
    if (!extra_headers.empty()) {
        out << extra_headers;
    }
    out << "\r\n";
    if (!head_only) {
        out << body;
    }
    return out.str();
}

std::string dispatch_admin_http(const http_request_head& req, const metrics_registry& metrics) {
    const bool is_head = (req.method_ == "HEAD");
    if (req.method_ != "GET" && !is_head) {
        return build_http_response(405, "text/plain; charset=utf-8", "method not allowed\n", is_head, "Allow: GET, HEAD\r\n");
    }

    if (req.path_ == "/metrics") {
        const std::string body = metrics.render_prometheus();
        return build_http_response(200, "text/plain; version=0.0.4; charset=utf-8", body, is_head);
    }
    if (req.path_ == "/livez") {
        const auto [status, msg] = metrics.live_status();
        return build_http_response(status, "text/plain; charset=utf-8", msg + "\n", is_head);
    }
    if (req.path_ == "/readyz") {
        const auto [status, msg] = metrics.ready_status();
        return build_http_response(status, "text/plain; charset=utf-8", msg + "\n", is_head);
    }
    if (req.path_ == "/dependencies") {
        const std::string body = metrics.render_dependencies_json();
        return build_http_response(200, "application/json", body, is_head);
    }
    return build_http_response(404, "text/plain; charset=utf-8", "not found\n", is_head);
}

}  // namespace veladns
