#include "tcp_dns_client.hpp"

#include <array>
#include <limits>
#include <utility>

namespace veladns {

namespace {

constexpr auto tcp_client_idle_timeout = std::chrono::seconds(30);
constexpr auto tcp_client_connect_timeout = std::chrono::milliseconds(1500);

}  // namespace

tcp_dns_client::tcp_dns_client(asio::io_context& io, std::string host, std::uint16_t port) :
    io_(io),
    host_(std::move(host)),
    port_(port),
    socket_(io),
    resolver_(io),
    idle_timer_(io) {}

tcp_dns_client::~tcp_dns_client() {
    stop();
}

void tcp_dns_client::stop() noexcept {
    if (stopping_) {
        return;
    }
    *alive_ = false;
    stopping_ = true;
    cancel_idle_timer();
    resolver_.cancel();
    fail_connection("stopped", true);
}

std::optional<std::uint16_t> tcp_dns_client::allocate_wire_id() noexcept {
    if (in_flight_.size() + retired_ids_.size() > std::numeric_limits<std::uint16_t>::max()) {
        return std::nullopt;
    }
    while (in_flight_.contains(next_id_) || retired_ids_.contains(next_id_)) {
        ++next_id_;
    }
    return next_id_++;
}

void tcp_dns_client::arm_idle_timer() {
    if (stopping_ || state_ != conn_state::connected || !in_flight_.empty() || !write_queue_.empty()) {
        return;
    }
    auto alive = alive_;
    idle_timer_.expires_after(tcp_client_idle_timeout);
    idle_timer_.async_wait([this, alive](const std::error_code& ec) {
        if (!ec && *alive && !stopping_ && state_ == conn_state::connected && in_flight_.empty() && write_queue_.empty()) {
            fail_connection("idle timeout", false);
        }
    });
}

void tcp_dns_client::cancel_idle_timer() noexcept {
    idle_timer_.cancel();
}

void tcp_dns_client::fail_connection(const std::string& reason, bool canceled) noexcept {
    cancel_idle_timer();
    close_tcp_socket(socket_);
    state_ = conn_state::disconnected;
    writing_ = false;
    write_queue_.clear();
    retired_ids_.clear();

    auto pending = std::move(in_flight_);
    in_flight_.clear();
    for (auto& [id, req] : pending) {
        if (!req->done_) {
            req->done_ = true;
            req->result_.ok_ = false;
            req->result_.canceled_ = canceled;
            req->result_.error_ = reason;
            req->wakeup_.cancel();
        }
    }
}

asio::awaitable<void> tcp_dns_client::write_loop() {
    auto alive = alive_;
    if (writing_) {
        co_return;
    }
    writing_ = true;

    while (*alive && !stopping_ && state_ == conn_state::connected && !write_queue_.empty()) {
        std::vector<std::uint8_t> framed = std::move(write_queue_.front());
        write_queue_.pop_front();

        std::error_code ec;
        co_await asio::async_write(socket_, asio::buffer(framed), asio::redirect_error(asio::use_awaitable, ec));
        if (!*alive || stopping_) {
            co_return;
        }
        if (ec) {
            fail_connection("write: " + ec.message(), ec == asio::error::operation_aborted);
            co_return;
        }
    }

    if (*alive) {
        writing_ = false;
        arm_idle_timer();
    }
    co_return;
}

asio::awaitable<void> tcp_dns_client::connect_and_read_loop() {
    auto alive = alive_;
    state_ = conn_state::connecting;
    cancel_idle_timer();

    auto connect_timed_out = std::make_shared<bool>(false);
    asio::steady_timer connect_timer(io_);
    connect_timer.expires_after(tcp_client_connect_timeout);
    connect_timer.async_wait([this, alive, connect_timed_out](const std::error_code& ec) {
        if (!ec && *alive && state_ == conn_state::connecting) {
            *connect_timed_out = true;
            resolver_.cancel();
            close_tcp_socket(socket_);
        }
    });

    std::error_code ec;
    asio::ip::tcp::endpoint endpoint;
    const auto addr = asio::ip::make_address_v4(host_, ec);
    if (!ec) {
        endpoint = asio::ip::tcp::endpoint(addr, port_);
    } else {
        auto resolved = co_await resolver_.async_resolve(asio::ip::tcp::v4(), host_, std::to_string(port_), asio::redirect_error(asio::use_awaitable, ec));
        if (!*alive || stopping_) {
            connect_timer.cancel();
            co_return;
        }
        if (ec || resolved.empty()) {
            connect_timer.cancel();
            const std::string msg = *connect_timed_out ? "resolve: timeout" : ("resolve: " + (ec ? ec.message() : std::string("host not found")));
            fail_connection(msg, !*connect_timed_out && ec == asio::error::operation_aborted);
            co_return;
        }
        endpoint = resolved.begin()->endpoint();
    }

    co_await socket_.async_connect(endpoint, asio::redirect_error(asio::use_awaitable, ec));
    connect_timer.cancel();
    if (!*alive || stopping_) {
        co_return;
    }
    if (ec) {
        const std::string msg = *connect_timed_out ? "connect: timeout" : ("connect: " + ec.message());
        fail_connection(msg, !*connect_timed_out && ec == asio::error::operation_aborted);
        co_return;
    }

    socket_.set_option(asio::ip::tcp::no_delay(true), ec);
    state_ = conn_state::connected;

    if (!write_queue_.empty() && !writing_) {
        asio::co_spawn(io_, write_loop(), asio::detached);
    } else {
        arm_idle_timer();
    }

    while (*alive && !stopping_ && state_ == conn_state::connected) {
        std::array<std::uint8_t, 2> len_buf{};
        co_await asio::async_read(socket_, asio::buffer(len_buf), asio::redirect_error(asio::use_awaitable, ec));
        if (!*alive || stopping_) {
            co_return;
        }
        if (ec) {
            fail_connection("read_len: " + ec.message(), false);
            co_return;
        }

        const std::uint16_t resp_len = static_cast<std::uint16_t>((static_cast<std::uint16_t>(len_buf[0]) << 8) | len_buf[1]);
        if (resp_len < 12) {
            fail_connection("read_len: invalid DNS length", false);
            co_return;
        }

        std::vector<std::uint8_t> body(resp_len);
        co_await asio::async_read(socket_, asio::buffer(body), asio::redirect_error(asio::use_awaitable, ec));
        if (!*alive || stopping_) {
            co_return;
        }
        if (ec) {
            fail_connection("read_body: " + ec.message(), false);
            co_return;
        }

        const std::uint16_t wire_id = static_cast<std::uint16_t>((static_cast<std::uint16_t>(body[0]) << 8) | body[1]);
        if (auto it = in_flight_.find(wire_id); it != in_flight_.end()) {
            auto req = std::move(it->second);
            in_flight_.erase(it);
            if (!req->done_) {
                req->done_ = true;
                req->result_.ok_ = true;
                req->result_.response_ = std::move(body);
                req->wakeup_.cancel();
            }
        } else {
            retired_ids_.erase(wire_id);
        }
        arm_idle_timer();
    }
    co_return;
}

asio::awaitable<tcp_dns_result> tcp_dns_client::async_exchange(std::vector<std::uint8_t> query, std::chrono::milliseconds timeout) {
    tcp_dns_result res;
    if (stopping_) {
        res.canceled_ = true;
        res.error_ = "stopped";
        co_return res;
    }
    if (query.size() < 12 || query.size() > 65535) {
        res.error_ = "invalid DNS query size";
        co_return res;
    }

    const std::uint16_t orig_id = static_cast<std::uint16_t>((static_cast<std::uint16_t>(query[0]) << 8) | query[1]);
    const auto wire_id = allocate_wire_id();
    if (!wire_id) {
        res.error_ = "no free DNS transaction ID on upstream connection";
        co_return res;
    }
    query[0] = static_cast<std::uint8_t>(*wire_id >> 8);
    query[1] = static_cast<std::uint8_t>(*wire_id);

    std::vector<std::uint8_t> framed;
    framed.reserve(2 + query.size());
    framed.push_back(static_cast<std::uint8_t>((query.size() >> 8) & 0xFFu));
    framed.push_back(static_cast<std::uint8_t>(query.size() & 0xFFu));
    framed.insert(framed.end(), query.begin(), query.end());

    auto alive = alive_;
    auto req = std::make_shared<pending_request>(io_);
    in_flight_.emplace(*wire_id, req);
    write_queue_.push_back(std::move(framed));
    cancel_idle_timer();

    if (state_ == conn_state::disconnected) {
        asio::co_spawn(io_, connect_and_read_loop(), asio::detached);
    } else if (state_ == conn_state::connected && !writing_) {
        asio::co_spawn(io_, write_loop(), asio::detached);
    }

    req->wakeup_.expires_after(timeout);
    std::error_code ec;
    co_await req->wakeup_.async_wait(asio::redirect_error(asio::use_awaitable, ec));

    if (!*alive) {
        if (req->done_) {
            if (req->result_.ok_ && req->result_.response_.size() >= 2) {
                req->result_.response_[0] = static_cast<std::uint8_t>((orig_id >> 8) & 0xFFu);
                req->result_.response_[1] = static_cast<std::uint8_t>(orig_id & 0xFFu);
            }
            co_return std::move(req->result_);
        }
        res.canceled_ = true;
        res.error_ = "canceled";
        co_return res;
    }

    if (req->done_) {
        if (req->result_.ok_ && req->result_.response_.size() >= 2) {
            req->result_.response_[0] = static_cast<std::uint8_t>((orig_id >> 8) & 0xFFu);
            req->result_.response_[1] = static_cast<std::uint8_t>(orig_id & 0xFFu);
        }
        co_return std::move(req->result_);
    }

    req->done_ = true;
    in_flight_.erase(*wire_id);
    retired_ids_.insert(*wire_id);
    arm_idle_timer();

    if (ec == asio::error::operation_aborted) {
        res.canceled_ = true;
        res.error_ = "canceled";
    } else {
        res.error_ = "timeout";
    }
    co_return res;
}

}  // namespace veladns
