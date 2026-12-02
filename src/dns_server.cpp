#include "dns_server.hpp"

#include <array>
#include <chrono>
#include <utility>
#include <vector>

#include "dns_wire.hpp"
#include "http_admin.hpp"
#include "tcp_dns_client.hpp"

namespace veladns {

namespace {

constexpr auto tcp_dns_idle_timeout = std::chrono::seconds(10);
constexpr auto admin_http_timeout = std::chrono::seconds(5);

bool is_expected_client_disconnect(const std::error_code& ec) noexcept {
    return ec == asio::error::eof ||
        ec == asio::error::operation_aborted ||
        ec == asio::error::connection_reset ||
        ec == asio::error::broken_pipe ||
        ec == asio::error::connection_aborted;
}

}  // namespace

dns_server::dns_server(
    asio::io_context& io,
    const config& cfg,
    dns_router& router,
    metrics_registry& metrics,
    const logger& log,
    std::size_t max_in_flight,
    std::size_t max_tcp_clients) :
    io_(io),
    cfg_(cfg),
    router_(router),
    metrics_(metrics),
    log_(log),
    max_in_flight_(max_in_flight),
    max_tcp_clients_(max_tcp_clients),
    main_udp_(io),
    main_tcp_(io),
    secure_udp_(io),
    secure_tcp_(io),
    admin_tcp_(io) {}

dns_server::~dns_server() {
    stop();
}

bool dns_server::bind_udp(asio::ip::udp::socket& sock, const asio::ip::address& addr, std::uint16_t port, std::string& error) {
    std::error_code ec;
    const auto proto = addr.is_v6() ? asio::ip::udp::v6() : asio::ip::udp::v4();
    sock.open(proto, ec);
    if (ec) {
        error = "udp open: " + ec.message();
        return false;
    }
    sock.set_option(asio::socket_base::reuse_address(true), ec);
    sock.bind(asio::ip::udp::endpoint(addr, port), ec);
    if (ec) {
        error = "udp bind(" + addr.to_string() + ":" + std::to_string(port) + "): " + ec.message();
        return false;
    }
    return true;
}

bool dns_server::bind_tcp(asio::ip::tcp::acceptor& acc, const asio::ip::address& addr, std::uint16_t port, std::string& error) {
    std::error_code ec;
    const auto proto = addr.is_v6() ? asio::ip::tcp::v6() : asio::ip::tcp::v4();
    acc.open(proto, ec);
    if (ec) {
        error = "tcp open: " + ec.message();
        return false;
    }
    acc.set_option(asio::socket_base::reuse_address(true), ec);
    acc.bind(asio::ip::tcp::endpoint(addr, port), ec);
    if (ec) {
        error = "tcp bind(" + addr.to_string() + ":" + std::to_string(port) + "): " + ec.message();
        return false;
    }
    acc.listen(asio::socket_base::max_listen_connections, ec);
    if (ec) {
        error = "tcp listen(" + addr.to_string() + ":" + std::to_string(port) + "): " + ec.message();
        return false;
    }
    return true;
}

bool dns_server::bind(std::string& error) {
    std::error_code addr_ec;
    const auto listen_ip = asio::ip::make_address(cfg_.listen_addr_, addr_ec);
    if (addr_ec) {
        error = "invalid listen address " + cfg_.listen_addr_ + ": " + addr_ec.message();
        return false;
    }

    std::string err;
    if (!bind_tcp(main_tcp_, listen_ip, cfg_.main_port_, err)) {
        error = "main " + err;
        return false;
    }
    const std::uint16_t main_port = main_tcp_.local_endpoint().port();
    if (!bind_udp(main_udp_, listen_ip, main_port, err)) {
        error = "main " + err;
        return false;
    }
    bound_main_port_ = main_port;

    if (!bind_tcp(secure_tcp_, listen_ip, cfg_.secure_port_, err)) {
        error = "secure " + err;
        return false;
    }
    const std::uint16_t secure_port = secure_tcp_.local_endpoint().port();
    if (!bind_udp(secure_udp_, listen_ip, secure_port, err)) {
        error = "secure " + err;
        return false;
    }
    bound_secure_port_ = secure_port;

    if (!bind_tcp(admin_tcp_, listen_ip, cfg_.metrics_port_, err)) {
        error = "admin " + err;
        return false;
    }
    bound_metrics_port_ = admin_tcp_.local_endpoint().port();
    return true;
}

void dns_server::serve() {
    if (stopping_) {
        return;
    }
    router_.start_background_tasks();
    asio::co_spawn(io_, udp_loop(main_udp_, false), asio::detached);
    asio::co_spawn(io_, tcp_accept_loop(main_tcp_, false), asio::detached);
    asio::co_spawn(io_, udp_loop(secure_udp_, true), asio::detached);
    asio::co_spawn(io_, tcp_accept_loop(secure_tcp_, true), asio::detached);
    asio::co_spawn(io_, admin_accept_loop(), asio::detached);
}

void dns_server::stop() noexcept {
    if (stopping_) {
        return;
    }
    stopping_ = true;

    std::error_code ec;
    main_udp_.close(ec);
    main_tcp_.close(ec);
    secure_udp_.close(ec);
    secure_tcp_.close(ec);
    admin_tcp_.close(ec);

    for (const auto& sock : active_tcp_sockets_) {
        close_tcp_socket(*sock);
    }
    active_tcp_sockets_.clear();
    router_.stop();
}

asio::awaitable<void> dns_server::udp_loop(asio::ip::udp::socket& sock, bool secure_listener) {
    std::vector<std::uint8_t> buf(4096);
    asio::ip::udp::endpoint remote;
    while (!stopping_) {
        std::error_code ec;
        const std::size_t n = co_await sock.async_receive_from(asio::buffer(buf), remote, asio::redirect_error(asio::use_awaitable, ec));
        if (ec) {
            if (stopping_ || ec == asio::error::operation_aborted) {
                break;
            }
            continue;
        }
        if (n < 12) {
            continue;
        }

        // Backpressure: cap concurrent in-flight UDP coroutines to prevent memory exhaustion under storms.
        if (in_flight_udp_ >= max_in_flight_) {
            auto& counters = secure_listener ? metrics_.secure_listener_ : metrics_.main_listener_;
            counters.err_total_ += 1;
            metrics_.inc_decision(decision_kind::rejected_overloaded);
            parsed_query pq;
            const std::span<const std::uint8_t> raw(buf.data(), n);
            if (parse_query(raw, pq)) {
                const auto servfail = build_empty_reply(pq, raw, dns_rcode_servfail);
                std::error_code send_ec;
                (void)sock.send_to(asio::buffer(servfail), remote, 0, send_ec);
            }
            continue;
        }

        std::vector<std::uint8_t> req(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n));
        const auto client_ep = remote;
        in_flight_udp_ += 1;
        asio::co_spawn(
            io_,
            [this, &sock, secure_listener, req = std::move(req), client_ep]() mutable -> asio::awaitable<void> {
            struct udp_slot_guard final {
                std::size_t& count_;
                ~udp_slot_guard() {
                    count_ -= 1;
                }
            } slot_guard{in_flight_udp_};

            if (stopping_) {
                co_return;
            }
            auto reply = co_await router_.handle_dns_request(std::move(req), secure_listener, true);
            if (!reply.empty() && !stopping_) {
                std::error_code send_ec;
                co_await sock.async_send_to(asio::buffer(reply), client_ep, asio::redirect_error(asio::use_awaitable, send_ec));
                if (send_ec && !stopping_) {
                    auto& counters = secure_listener ? metrics_.secure_listener_ : metrics_.main_listener_;
                    if (is_expected_client_disconnect(send_ec)) {
                        counters.canceled_total_ += 1;
                    } else {
                        counters.err_total_ += 1;
                    }
                }
            }
            co_return;
        },
            asio::detached);
    }
    co_return;
}

asio::awaitable<void> dns_server::tcp_accept_loop(asio::ip::tcp::acceptor& acc, bool secure_listener) {
    while (!stopping_) {
        std::error_code ec;
        auto sock = co_await acc.async_accept(asio::redirect_error(asio::use_awaitable, ec));
        if (ec) {
            if (stopping_ || ec == asio::error::operation_aborted) {
                break;
            }
            continue;
        }
        if (active_tcp_sockets_.size() >= max_tcp_clients_) {
            close_tcp_socket(sock);
            metrics_.inc_decision(decision_kind::rejected_overloaded);
            continue;
        }
        auto shared_sock = std::make_shared<asio::ip::tcp::socket>(std::move(sock));
        active_tcp_sockets_.insert(shared_sock);
        asio::co_spawn(io_, handle_tcp_dns_client(std::move(shared_sock), secure_listener), asio::detached);
    }
    co_return;
}

asio::awaitable<void> dns_server::handle_tcp_dns_client(std::shared_ptr<asio::ip::tcp::socket> sock, bool secure_listener) {
    std::error_code ec;
    sock->set_option(asio::ip::tcp::no_delay(true), ec);

    asio::steady_timer idle_timer(io_);
    auto arm_timeout = [&]() {
        idle_timer.expires_after(tcp_dns_idle_timeout);
        idle_timer.async_wait([sock](const std::error_code& tec) {
            if (!tec) {
                close_tcp_socket(*sock);
            }
        });
    };

    while (!stopping_) {
        std::array<std::uint8_t, 2> len_buf{};
        arm_timeout();
        co_await asio::async_read(*sock, asio::buffer(len_buf), asio::redirect_error(asio::use_awaitable, ec));
        idle_timer.cancel();
        if (ec || stopping_) {
            break;
        }
        const std::uint16_t len = static_cast<std::uint16_t>((static_cast<std::uint16_t>(len_buf[0]) << 8) | len_buf[1]);
        if (len < 12) {
            break;
        }

        std::vector<std::uint8_t> req(len);
        arm_timeout();
        co_await asio::async_read(*sock, asio::buffer(req), asio::redirect_error(asio::use_awaitable, ec));
        idle_timer.cancel();
        if (ec || stopping_) {
            break;
        }

        auto reply = co_await router_.handle_dns_request(std::move(req), secure_listener, false);
        if (reply.empty() || reply.size() > 65535 || stopping_) {
            break;
        }

        std::vector<std::uint8_t> framed;
        framed.reserve(2 + reply.size());
        framed.push_back(static_cast<std::uint8_t>((reply.size() >> 8) & 0xFFu));
        framed.push_back(static_cast<std::uint8_t>(reply.size() & 0xFFu));
        framed.insert(framed.end(), reply.begin(), reply.end());

        arm_timeout();
        co_await asio::async_write(*sock, asio::buffer(framed), asio::redirect_error(asio::use_awaitable, ec));
        idle_timer.cancel();
        if (ec) {
            if (!stopping_) {
                auto& counters = secure_listener ? metrics_.secure_listener_ : metrics_.main_listener_;
                if (is_expected_client_disconnect(ec)) {
                    counters.canceled_total_ += 1;
                } else {
                    counters.err_total_ += 1;
                }
            }
            break;
        }
    }

    idle_timer.cancel();
    close_tcp_socket(*sock);
    active_tcp_sockets_.erase(sock);
    co_return;
}

asio::awaitable<void> dns_server::admin_accept_loop() {
    while (!stopping_) {
        std::error_code ec;
        auto sock = co_await admin_tcp_.async_accept(asio::redirect_error(asio::use_awaitable, ec));
        if (ec) {
            if (stopping_ || ec == asio::error::operation_aborted) {
                break;
            }
            continue;
        }
        if (active_tcp_sockets_.size() >= max_tcp_clients_) {
            close_tcp_socket(sock);
            continue;
        }
        auto shared_sock = std::make_shared<asio::ip::tcp::socket>(std::move(sock));
        active_tcp_sockets_.insert(shared_sock);
        asio::co_spawn(io_, handle_admin_http_client(std::move(shared_sock)), asio::detached);
    }
    co_return;
}

asio::awaitable<void> dns_server::handle_admin_http_client(std::shared_ptr<asio::ip::tcp::socket> sock) {
    std::error_code ec;
    sock->set_option(asio::ip::tcp::no_delay(true), ec);

    asio::steady_timer deadline_timer(io_);
    deadline_timer.expires_after(admin_http_timeout);
    deadline_timer.async_wait([sock](const std::error_code& tec) {
        if (!tec) {
            close_tcp_socket(*sock);
        }
    });

    std::string req_buf;
    std::array<char, 1024> chunk{};
    http_request_head head;
    http_parse_status status = http_parse_status::need_input;

    while (!stopping_ && status == http_parse_status::need_input) {
        const std::size_t n = co_await sock->async_read_some(asio::buffer(chunk), asio::redirect_error(asio::use_awaitable, ec));
        if (ec || n == 0 || stopping_) {
            break;
        }
        req_buf.append(chunk.data(), n);
        status = parse_http_request_head(req_buf, head);
    }

    if (!stopping_ && status != http_parse_status::need_input) {
        std::string resp;
        if (status == http_parse_status::complete) {
            resp = dispatch_admin_http(head, metrics_);
        } else if (status == http_parse_status::header_too_large) {
            resp = build_http_response(431, "text/plain; charset=utf-8", "request header fields too large\n");
        } else {
            resp = build_http_response(400, "text/plain; charset=utf-8", "bad request\n");
        }
        co_await asio::async_write(*sock, asio::buffer(resp), asio::redirect_error(asio::use_awaitable, ec));
    }

    deadline_timer.cancel();
    close_tcp_socket(*sock);
    active_tcp_sockets_.erase(sock);
    co_return;
}

}  // namespace veladns
