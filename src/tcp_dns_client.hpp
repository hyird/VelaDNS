#pragma once

#include <chrono>
#include <cstdint>
#include <deque>
#include <memory>
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <asio.hpp>

namespace veladns {

inline void close_tcp_socket(asio::ip::tcp::socket& sock) noexcept {
    std::error_code ec;
    sock.cancel(ec);
    sock.shutdown(asio::ip::tcp::socket::shutdown_both, ec);
    sock.close(ec);
}

// A pending connection keeps the acceptor readable even when the OS cannot allocate a socket.
inline asio::awaitable<void> backoff_on_accept_error(asio::io_context& io, std::error_code ec) {
    if (ec == std::errc::too_many_files_open || ec == std::errc::too_many_files_open_in_system ||
        ec == std::errc::no_buffer_space || ec == std::errc::not_enough_memory) {
        asio::steady_timer timer(io, std::chrono::milliseconds(50));
        co_await timer.async_wait(asio::redirect_error(asio::use_awaitable, ec));
    }
}

struct tcp_dns_result final {
    bool ok_{false};
    bool canceled_{false};
    std::string error_{};
    std::vector<std::uint8_t> response_{};
};

// Single-threaded persistent RFC 7766 TCP DNS client with Transaction ID pipelining,
// serialized writes, automatic reconnect, and idle keepalive timeout.
class tcp_dns_client final {
public:
    tcp_dns_client(asio::io_context& io, std::string host, std::uint16_t port);
    ~tcp_dns_client();

    tcp_dns_client(const tcp_dns_client&) = delete;
    tcp_dns_client& operator=(const tcp_dns_client&) = delete;

    [[nodiscard]] asio::awaitable<tcp_dns_result> async_exchange(std::vector<std::uint8_t> query, std::chrono::milliseconds timeout);
    void stop() noexcept;

private:
    enum class conn_state : std::uint8_t {
        disconnected = 0,
        connecting = 1,
        connected = 2,
    };

    struct pending_request final {
        bool done_{false};
        tcp_dns_result result_{};
        asio::steady_timer wakeup_;

        explicit pending_request(asio::io_context& io) :
            wakeup_(io) {}
    };

    [[nodiscard]] std::optional<std::uint16_t> allocate_wire_id() noexcept;
    void arm_idle_timer();
    void cancel_idle_timer() noexcept;
    void fail_connection(const std::string& reason, bool canceled) noexcept;
    asio::awaitable<void> connect_and_read_loop();
    asio::awaitable<void> write_loop();

    asio::io_context& io_;
    std::string host_{};
    std::uint16_t port_{53};

    conn_state state_{conn_state::disconnected};
    bool writing_{false};
    bool stopping_{false};
    std::uint16_t next_id_{1};

    asio::ip::tcp::socket socket_;
    asio::ip::tcp::resolver resolver_;
    asio::steady_timer idle_timer_;

    std::unordered_map<std::uint16_t, std::shared_ptr<pending_request>> in_flight_{};
    // Late replies must not satisfy another request after the 16-bit ID wraps.
    std::unordered_set<std::uint16_t> retired_ids_{};
    std::deque<std::vector<std::uint8_t>> write_queue_{};
    std::shared_ptr<bool> alive_{std::make_shared<bool>(true)};
};

}  // namespace veladns
