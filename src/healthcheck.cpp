#include "healthcheck.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <string_view>
#include <vector>

#include "dns_wire.hpp"

namespace veladns {

namespace {

class fd_guard final {
public:
    explicit fd_guard(int fd) noexcept :
        fd_(fd) {}
    ~fd_guard() {
        if (fd_ >= 0) {
            ::close(fd_);
        }
    }
    fd_guard(const fd_guard&) = delete;
    fd_guard& operator=(const fd_guard&) = delete;

    [[nodiscard]] int get() const noexcept {
        return fd_;
    }

private:
    int fd_{-1};
};

bool set_socket_timeout(int fd, int seconds) noexcept {
    struct timeval tv{};
    tv.tv_sec = seconds;
    tv.tv_usec = 0;
    return ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) == 0 &&
        ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv)) == 0;
}

bool check_readyz_http(std::uint16_t port, std::string& error) {
    fd_guard sock(::socket(AF_INET, SOCK_STREAM, 0));
    if (sock.get() < 0) {
        error = std::string("socket: ") + std::strerror(errno);
        return false;
    }
    (void)set_socket_timeout(sock.get(), 3);

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (::connect(sock.get(), reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        error = "connect readyz failed: " + std::string(std::strerror(errno));
        return false;
    }

    const std::string req = "GET /readyz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    std::size_t sent = 0;
    while (sent < req.size()) {
        const ssize_t n = ::send(sock.get(), req.data() + sent, req.size() - sent, 0);
        if (n <= 0) {
            error = "send readyz request failed";
            return false;
        }
        sent += static_cast<std::size_t>(n);
    }

    std::string resp;
    char buf[1024];
    while (resp.size() < 8192) {
        const ssize_t n = ::recv(sock.get(), buf, sizeof(buf), 0);
        if (n < 0) {
            error = "recv readyz response failed";
            return false;
        }
        if (n == 0) {
            break;
        }
        resp.append(buf, static_cast<std::size_t>(n));
    }

    const std::size_t line_end = resp.find("\r\n");
    if (line_end == std::string::npos) {
        error = "invalid readyz HTTP response";
        return false;
    }
    const std::string_view status_line(resp.data(), line_end);
    if (status_line.find(" 200 ") == std::string_view::npos) {
        error = "readyz returned non-200 status: " + std::string(status_line);
        return false;
    }
    const std::size_t body_pos = resp.find("\r\n\r\n");
    if (body_pos == std::string::npos) {
        error = "readyz missing HTTP body";
        return false;
    }
    const std::string_view body(resp.data() + body_pos + 4, resp.size() - (body_pos + 4));
    if (body.rfind("ok", 0) != 0 && body.rfind("degraded", 0) != 0) {
        error = "readyz body not healthy: " + std::string(body);
        return false;
    }
    return true;
}

bool check_secure_dns(std::uint16_t port, std::string& error) {
    fd_guard sock(::socket(AF_INET, SOCK_DGRAM, 0));
    if (sock.get() < 0) {
        error = std::string("udp socket: ") + std::strerror(errno);
        return false;
    }
    (void)set_socket_timeout(sock.get(), 3);

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    const auto query = build_query_packet(0x5A5A, "example.com.", dns_type_a, dns_class_in, false, false, 1232);
    const ssize_t sent = ::sendto(sock.get(), query.data(), query.size(), 0, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    if (sent != static_cast<ssize_t>(query.size())) {
        error = "sendto secure DNS failed";
        return false;
    }

    std::vector<std::uint8_t> reply(2048);
    const ssize_t n = ::recvfrom(sock.get(), reply.data(), reply.size(), 0, nullptr, nullptr);
    if (n < 12) {
        error = "recvfrom secure DNS failed";
        return false;
    }
    reply.resize(static_cast<std::size_t>(n));

    response_info info;
    if (!inspect_response(reply, dns_type_a, info) || !info.is_response_) {
        error = "secure DNS returned malformed packet";
        return false;
    }
    if (info.rcode_ != dns_rcode_noerror || info.ipv4_answers_.empty()) {
        error = std::string("secure DNS example.com lookup returned ") + rcode_name(info.rcode_) + " with " + std::to_string(info.ipv4_answers_.size()) + " A records";
        return false;
    }
    return true;
}

}  // namespace

int run_healthcheck(std::uint16_t metrics_port, std::uint16_t secure_port, std::string& error) {
    if (!check_readyz_http(metrics_port, error)) {
        return 1;
    }
    if (!check_secure_dns(secure_port, error)) {
        return 1;
    }
    return 0;
}

}  // namespace veladns
