#include "tcp_dns_client.hpp"

#include <array>
#include <memory>
#include <utility>

namespace veladns {

tcp_dns_client::tcp_dns_client(asio::io_context& io, std::string host, std::uint16_t port) :
    io_(io),
    host_(std::move(host)),
    port_(port) {}

asio::awaitable<tcp_dns_result> tcp_dns_client::async_exchange(std::vector<std::uint8_t> query, std::chrono::milliseconds timeout) {
    tcp_dns_result res;
    if (query.size() < 12 || query.size() > 65535) {
        res.error_ = "invalid DNS query size";
        co_return res;
    }

    // Own the framed query bytes before the first suspension point.
    std::vector<std::uint8_t> framed;
    framed.reserve(2 + query.size());
    framed.push_back(static_cast<std::uint8_t>((query.size() >> 8) & 0xFFu));
    framed.push_back(static_cast<std::uint8_t>(query.size() & 0xFFu));
    framed.insert(framed.end(), query.begin(), query.end());

    auto socket = std::make_shared<asio::ip::tcp::socket>(io_);
    auto resolver = std::make_shared<asio::ip::tcp::resolver>(io_);
    auto timed_out = std::make_shared<bool>(false);
    asio::steady_timer timer(io_);
    timer.expires_after(timeout);
    timer.async_wait([socket, resolver, timed_out](const std::error_code& ec) {
        if (!ec) {
            *timed_out = true;
            resolver->cancel();
            close_tcp_socket(*socket);
        }
    });

    auto finish_error = [&](const std::error_code& ec, const char* stage) {
        timer.cancel();
        resolver->cancel();
        close_tcp_socket(*socket);
        if (*timed_out) {
            res.timed_out_ = true;
            res.error_ = std::string(stage) + ": timeout";
        } else if (ec == asio::error::operation_aborted) {
            res.canceled_ = true;
            res.error_ = std::string(stage) + ": canceled";
        } else {
            res.error_ = std::string(stage) + ": " + ec.message();
        }
    };

    std::error_code ec;
    asio::ip::tcp::endpoint endpoint;
    const auto addr = asio::ip::make_address_v4(host_, ec);
    if (!ec) {
        endpoint = asio::ip::tcp::endpoint(addr, port_);
    } else {
        auto resolved = co_await resolver->async_resolve(asio::ip::tcp::v4(), host_, std::to_string(port_), asio::redirect_error(asio::use_awaitable, ec));
        if (ec || resolved.empty()) {
            finish_error(ec ? ec : asio::error::host_not_found, "resolve");
            co_return res;
        }
        endpoint = resolved.begin()->endpoint();
    }

    co_await socket->async_connect(endpoint, asio::redirect_error(asio::use_awaitable, ec));
    if (ec) {
        finish_error(ec, "connect");
        co_return res;
    }

    socket->set_option(asio::ip::tcp::no_delay(true), ec);

    co_await asio::async_write(*socket, asio::buffer(framed), asio::redirect_error(asio::use_awaitable, ec));
    if (ec) {
        finish_error(ec, "write");
        co_return res;
    }

    std::array<std::uint8_t, 2> len_buf{};
    co_await asio::async_read(*socket, asio::buffer(len_buf), asio::redirect_error(asio::use_awaitable, ec));
    if (ec) {
        finish_error(ec, "read_len");
        co_return res;
    }
    const std::uint16_t resp_len = static_cast<std::uint16_t>((static_cast<std::uint16_t>(len_buf[0]) << 8) | len_buf[1]);
    if (resp_len < 12) {
        finish_error(asio::error::invalid_argument, "read_len");
        co_return res;
    }

    res.response_.resize(resp_len);
    co_await asio::async_read(*socket, asio::buffer(res.response_), asio::redirect_error(asio::use_awaitable, ec));
    if (ec) {
        res.response_.clear();
        finish_error(ec, "read_body");
        co_return res;
    }

    timer.cancel();
    close_tcp_socket(*socket);
    res.ok_ = true;
    co_return res;
}

}  // namespace veladns
