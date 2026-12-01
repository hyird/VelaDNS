#pragma once

#include <chrono>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include <asio.hpp>

namespace veladns {

inline void close_tcp_socket(asio::ip::tcp::socket& sock) noexcept {
    std::error_code ec;
    sock.cancel(ec);
    sock.shutdown(asio::ip::tcp::socket::shutdown_both, ec);
    sock.close(ec);
}

struct tcp_dns_result final {
    bool ok_{false};
    bool timed_out_{false};
    bool canceled_{false};
    std::string error_{};
    std::vector<std::uint8_t> response_{};
};

// Worker-local asynchronous TCP DNS client (RFC 1035 2-byte length prefix).
// Used for AUTO_FORWARD (Mihomo) queries and DoH provider bootstrap lookups.
class tcp_dns_client final {
public:
    tcp_dns_client(asio::io_context& io, std::string host, std::uint16_t port);

    [[nodiscard]] asio::awaitable<tcp_dns_result> async_exchange(std::vector<std::uint8_t> query, std::chrono::milliseconds timeout);

    [[nodiscard]] const std::string& host() const noexcept {
        return host_;
    }

    [[nodiscard]] std::uint16_t port() const noexcept {
        return port_;
    }

private:
    asio::io_context& io_;
    std::string host_{};
    std::uint16_t port_{53};
};

}  // namespace veladns
