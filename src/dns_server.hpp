#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_set>

#include <asio.hpp>

#include "config.hpp"
#include "dns_router.hpp"
#include "logger.hpp"
#include "metrics.hpp"

namespace veladns {

inline constexpr std::size_t default_max_in_flight_queries = 512;
inline constexpr std::size_t default_max_tcp_clients = 256;

// Single-threaded Asio network server binding :53 (UDP/TCP), :5304 (UDP/TCP), and :5308 (HTTP)
// with bounded in-flight concurrency (backpressure) and direct-disconnect shutdown.
class dns_server final {
public:
    dns_server(
        asio::io_context& io,
        const config& cfg,
        dns_router& router,
        metrics_registry& metrics,
        const logger& log,
        std::size_t max_in_flight = default_max_in_flight_queries,
        std::size_t max_tcp_clients = default_max_tcp_clients);

    ~dns_server();

    dns_server(const dns_server&) = delete;
    dns_server& operator=(const dns_server&) = delete;

    [[nodiscard]] bool bind(std::string& error);
    void serve();
    void stop() noexcept;

    [[nodiscard]] std::uint16_t bound_main_port() const noexcept {
        return bound_main_port_;
    }
    [[nodiscard]] std::uint16_t bound_secure_port() const noexcept {
        return bound_secure_port_;
    }
    [[nodiscard]] std::uint16_t bound_metrics_port() const noexcept {
        return bound_metrics_port_;
    }

private:
    [[nodiscard]] bool bind_udp(asio::ip::udp::socket& sock, const asio::ip::address& addr, std::uint16_t port, std::string& error);
    [[nodiscard]] bool bind_tcp(asio::ip::tcp::acceptor& acc, const asio::ip::address& addr, std::uint16_t port, std::string& error);

    asio::awaitable<void> udp_loop(asio::ip::udp::socket& sock, bool secure_listener);
    asio::awaitable<void> tcp_accept_loop(asio::ip::tcp::acceptor& acc, bool secure_listener);
    asio::awaitable<void> handle_tcp_dns_client(std::shared_ptr<asio::ip::tcp::socket> sock, bool secure_listener);
    asio::awaitable<void> admin_accept_loop();
    asio::awaitable<void> handle_admin_http_client(std::shared_ptr<asio::ip::tcp::socket> sock);

    asio::io_context& io_;
    config cfg_;
    dns_router& router_;
    metrics_registry& metrics_;
    const logger& log_;

    std::size_t max_in_flight_{default_max_in_flight_queries};
    std::size_t max_tcp_clients_{default_max_tcp_clients};
    std::size_t in_flight_udp_{0};

    asio::ip::udp::socket main_udp_;
    asio::ip::tcp::acceptor main_tcp_;
    asio::ip::udp::socket secure_udp_;
    asio::ip::tcp::acceptor secure_tcp_;
    asio::ip::tcp::acceptor admin_tcp_;
    std::unordered_set<std::shared_ptr<asio::ip::tcp::socket>> active_tcp_sockets_{};

    std::uint16_t bound_main_port_{0};
    std::uint16_t bound_secure_port_{0};
    std::uint16_t bound_metrics_port_{0};
    bool stopping_{false};
};

}  // namespace veladns
