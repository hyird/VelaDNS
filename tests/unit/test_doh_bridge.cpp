#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <string>
#include <thread>
#include <vector>

#include <asio.hpp>

#include "curl_multi_asio.hpp"
#include "dns_wire.hpp"
#include "doh_bridge.hpp"
#include "test_harness.hpp"

namespace {

template <typename awaitable_fn>
auto run_coro(asio::io_context& io, awaitable_fn&& fn) {
    using result_type = typename decltype(fn())::value_type;
    result_type out{};
    asio::co_spawn(
        io,
        [&]() -> asio::awaitable<void> {
        out = co_await fn();
        co_return;
    },
        asio::detached);
    io.run();
    io.restart();
    return out;
}

}  // namespace

VELADNS_TEST(doh_tier_fast_primary_skips_secondary) {
    asio::io_context io(1);
    int secondary_calls = 0;

    veladns::doh_tier_spec tier;
    tier.name_ = "fast";
    tier.stagger_delay_ = std::chrono::milliseconds(150);
    tier.resolvers_.push_back([](std::vector<std::uint8_t>) -> asio::awaitable<veladns::doh_exchange_result> {
        veladns::doh_exchange_result r;
        r.ok_ = true;
        r.response_ = {1, 2, 3, 4};
        co_return r;
    });
    tier.resolvers_.push_back([&](std::vector<std::uint8_t>) -> asio::awaitable<veladns::doh_exchange_result> {
        secondary_calls++;
        veladns::doh_exchange_result r;
        r.ok_ = true;
        r.response_ = {9, 9, 9, 9};
        co_return r;
    });

    const auto res = run_coro(io, [&]() {
        return veladns::execute_doh_tier(io, tier, {0xAA, 0xBB});
    });
    ASSERT_TRUE(res.ok_);
    ASSERT_EQ(res.response_.size(), static_cast<std::size_t>(4));
    ASSERT_EQ(res.response_[0], static_cast<std::uint8_t>(1));
    ASSERT_EQ(secondary_calls, 0);
}

VELADNS_TEST(doh_tier_staggered_hedge_bypasses_hung_primary_and_cancels_it) {
    asio::io_context io(1);
    bool primary_canceled = false;

    veladns::doh_tier_spec tier;
    tier.name_ = "hedge";
    tier.budget_ = std::chrono::milliseconds(1000);
    tier.stagger_delay_ = std::chrono::milliseconds(40);

    tier.resolvers_.push_back([&](std::vector<std::uint8_t>) -> asio::awaitable<veladns::doh_exchange_result> {
        asio::steady_timer t(io);
        t.expires_after(std::chrono::seconds(5));
        std::error_code ec;
        co_await t.async_wait(asio::redirect_error(asio::use_awaitable, ec));
        if (ec == asio::error::operation_aborted) {
            primary_canceled = true;
        }
        veladns::doh_exchange_result r;
        r.canceled_ = true;
        co_return r;
    });

    tier.resolvers_.push_back([&](std::vector<std::uint8_t>) -> asio::awaitable<veladns::doh_exchange_result> {
        asio::steady_timer t(io);
        t.expires_after(std::chrono::milliseconds(15));
        std::error_code ec;
        co_await t.async_wait(asio::redirect_error(asio::use_awaitable, ec));
        veladns::doh_exchange_result r;
        r.ok_ = true;
        r.response_ = {7, 7, 7, 7};
        co_return r;
    });

    const auto started = std::chrono::steady_clock::now();
    const auto res = run_coro(io, [&]() {
        return veladns::execute_doh_tier(io, tier, {0x11, 0x22});
    });
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);

    ASSERT_TRUE(res.ok_);
    ASSERT_EQ(res.response_[0], static_cast<std::uint8_t>(7));
    ASSERT_TRUE(primary_canceled);
    ASSERT_TRUE(elapsed.count() < 500);
}

VELADNS_TEST(doh_tier_immediate_failover_skips_stagger_delay) {
    asio::io_context io(1);

    veladns::doh_tier_spec tier;
    tier.name_ = "skip-stagger";
    tier.stagger_delay_ = std::chrono::milliseconds(500);

    tier.resolvers_.push_back([](std::vector<std::uint8_t>) -> asio::awaitable<veladns::doh_exchange_result> {
        veladns::doh_exchange_result r;
        r.error_ = "backoff skip";
        co_return r;
    });
    tier.resolvers_.push_back([](std::vector<std::uint8_t>) -> asio::awaitable<veladns::doh_exchange_result> {
        veladns::doh_exchange_result r;
        r.ok_ = true;
        r.response_ = {4, 2};
        co_return r;
    });

    const auto started = std::chrono::steady_clock::now();
    const auto res = run_coro(io, [&]() {
        return veladns::execute_doh_tier(io, tier, {0x01});
    });
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started);

    ASSERT_TRUE(res.ok_);
    ASSERT_EQ(res.response_[0], static_cast<std::uint8_t>(4));
    ASSERT_TRUE(elapsed.count() < 200);
}

VELADNS_TEST(doh_tiers_budget_isolation_falls_through_to_tier2) {
    asio::io_context io(1);
    bool tier1_canceled = false;

    veladns::doh_tier_spec tier1;
    tier1.name_ = "auto-forward";
    tier1.budget_ = std::chrono::milliseconds(60);
    tier1.stagger_delay_ = std::chrono::milliseconds(20);
    tier1.resolvers_.push_back([&](std::vector<std::uint8_t>) -> asio::awaitable<veladns::doh_exchange_result> {
        asio::steady_timer t(io);
        t.expires_after(std::chrono::seconds(5));
        std::error_code ec;
        co_await t.async_wait(asio::redirect_error(asio::use_awaitable, ec));
        if (ec == asio::error::operation_aborted) {
            tier1_canceled = true;
        }
        veladns::doh_exchange_result r;
        r.canceled_ = true;
        co_return r;
    });

    veladns::doh_tier_spec tier2;
    tier2.name_ = "direct";
    tier2.budget_ = std::chrono::milliseconds(0);
    tier2.stagger_delay_ = std::chrono::milliseconds(20);
    tier2.resolvers_.push_back([](std::vector<std::uint8_t>) -> asio::awaitable<veladns::doh_exchange_result> {
        veladns::doh_exchange_result r;
        r.ok_ = true;
        r.response_ = {3, 6, 0};
        co_return r;
    });

    const std::vector<veladns::doh_tier_spec> tiers = {tier1, tier2};
    const auto res = run_coro(io, [&]() {
        return veladns::execute_doh_tiers(io, tiers, {0x55}, std::chrono::milliseconds(1000));
    });

    ASSERT_TRUE(res.ok_);
    ASSERT_TRUE(tier1_canceled);
    ASSERT_EQ(res.response_.size(), static_cast<std::size_t>(3));
    ASSERT_EQ(res.response_[0], static_cast<std::uint8_t>(3));
}

VELADNS_TEST(curl_multi_asio_real_http_post_doh_and_cancel) {
    // Local loopback HTTP server verifying real libcurl multi + Asio epoll socket/timer callbacks.
    asio::io_context srv_io(1);
    asio::ip::tcp::acceptor acc(srv_io, asio::ip::tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
    const std::uint16_t port = acc.local_endpoint().port();
    std::atomic<bool> stop_srv{false};

    auto serve_fn = [&]() -> asio::awaitable<void> {
        while (!stop_srv.load()) {
            std::error_code ec;
            auto sock = co_await acc.async_accept(asio::redirect_error(asio::use_awaitable, ec));
            if (ec) {
                break;
            }
            asio::co_spawn(
                srv_io,
                [sock = std::move(sock)]() mutable -> asio::awaitable<void> {
                std::string buf;
                std::array<char, 1024> tmp{};
                std::error_code rec;
                while (buf.find("\r\n\r\n") == std::string::npos) {
                    const std::size_t n = co_await sock.async_read_some(asio::buffer(tmp), asio::redirect_error(asio::use_awaitable, rec));
                    if (rec || n == 0) {
                        co_return;
                    }
                    buf.append(tmp.data(), n);
                }
                const std::size_t header_end = buf.find("\r\n\r\n") + 4;
                std::size_t content_len = 0;
                if (auto cl = buf.find("Content-Length:"); cl != std::string::npos) {
                    content_len = std::stoul(buf.substr(cl + 15));
                }
                while (buf.size() < header_end + content_len) {
                    const std::size_t n = co_await sock.async_read_some(asio::buffer(tmp), asio::redirect_error(asio::use_awaitable, rec));
                    if (rec || n == 0) {
                        co_return;
                    }
                    buf.append(tmp.data(), n);
                }
                const std::vector<std::uint8_t> req_body(buf.begin() + static_cast<std::ptrdiff_t>(header_end), buf.begin() + static_cast<std::ptrdiff_t>(header_end + content_len));
                veladns::parsed_query pq;
                if (!veladns::parse_query(req_body, pq)) {
                    co_return;
                }
                auto dns_reply = veladns::build_empty_reply(pq, req_body, veladns::dns_rcode_noerror);
                dns_reply.resize(pq.question_end_);
                dns_reply[6] = 0;
                dns_reply[7] = 1;
                dns_reply[10] = 0;
                dns_reply[11] = 0;
                dns_reply.insert(dns_reply.end(), {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184, 216, 34});

                const std::string hdr =
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/dns-message\r\n"
                    "Content-Length: " +
                    std::to_string(dns_reply.size()) +
                    "\r\n"
                    "Connection: close\r\n\r\n";
                std::vector<std::uint8_t> resp(hdr.begin(), hdr.end());
                resp.insert(resp.end(), dns_reply.begin(), dns_reply.end());
                co_await asio::async_write(sock, asio::buffer(resp), asio::redirect_error(asio::use_awaitable, rec));
                co_return;
            },
                asio::detached);
        }
        co_return;
    };
    asio::co_spawn(srv_io, serve_fn(), asio::detached);
    std::thread srv_thread([&]() {
        srv_io.run();
    });

    asio::io_context client_io(1);
    veladns::curl_multi_asio curl(client_io);
    const auto query = veladns::build_query_packet(0x0000, "example.com.", veladns::dns_type_a, veladns::dns_class_in, false, false, 512);
    const std::string url = "http://127.0.0.1:" + std::to_string(port) + "/dns-query";

    const auto http_res = run_coro(client_io, [&]() {
        return curl.async_post_doh(url, "", query, std::chrono::milliseconds(2000), std::chrono::milliseconds(3000));
    });

    curl.stop();
    stop_srv.store(true);
    asio::post(srv_io, [&]() {
        std::error_code ec;
        acc.close(ec);
    });
    srv_thread.join();

    ASSERT_TRUE(http_res.ok_);
    ASSERT_EQ(http_res.http_status_, 200L);
    veladns::response_info info;
    ASSERT_TRUE(veladns::inspect_response(http_res.body_, veladns::dns_type_a, info));
    ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
    ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
    ASSERT_EQ(info.ipv4_answers_[0], ((93u << 24) | (184u << 16) | (216u << 8) | 34u));
}

VELADNS_TEST(doh_upstream_inline_half_open_recovers_without_servfail) {
    asio::io_context srv_io(1);
    asio::ip::tcp::acceptor acc(srv_io, asio::ip::tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
    const std::uint16_t port = acc.local_endpoint().port();
    std::atomic<bool> stop_srv{false};

    auto serve_fn = [&]() -> asio::awaitable<void> {
        while (!stop_srv.load()) {
            std::error_code ec;
            auto sock = co_await acc.async_accept(asio::redirect_error(asio::use_awaitable, ec));
            if (ec) {
                break;
            }
            asio::co_spawn(
                srv_io,
                [sock = std::move(sock)]() mutable -> asio::awaitable<void> {
                std::string buf;
                std::array<char, 1024> tmp{};
                std::error_code rec;
                while (buf.find("\r\n\r\n") == std::string::npos) {
                    const std::size_t n = co_await sock.async_read_some(asio::buffer(tmp), asio::redirect_error(asio::use_awaitable, rec));
                    if (rec || n == 0) {
                        co_return;
                    }
                    buf.append(tmp.data(), n);
                }
                const std::size_t header_end = buf.find("\r\n\r\n") + 4;
                std::size_t content_len = 0;
                if (auto cl = buf.find("Content-Length:"); cl != std::string::npos) {
                    content_len = std::stoul(buf.substr(cl + 15));
                }
                while (buf.size() < header_end + content_len) {
                    const std::size_t n = co_await sock.async_read_some(asio::buffer(tmp), asio::redirect_error(asio::use_awaitable, rec));
                    if (rec || n == 0) {
                        co_return;
                    }
                    buf.append(tmp.data(), n);
                }
                const std::vector<std::uint8_t> req_body(buf.begin() + static_cast<std::ptrdiff_t>(header_end), buf.begin() + static_cast<std::ptrdiff_t>(header_end + content_len));
                veladns::parsed_query pq;
                if (!veladns::parse_query(req_body, pq)) {
                    co_return;
                }
                auto dns_reply = veladns::build_empty_reply(pq, req_body, veladns::dns_rcode_noerror);
                dns_reply.resize(pq.question_end_);
                dns_reply[6] = 0;
                dns_reply[7] = 1;
                dns_reply[10] = 0;
                dns_reply[11] = 0;
                dns_reply.insert(dns_reply.end(), {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2, 3, 4});

                const std::string hdr =
                    "HTTP/1.1 200 OK\r\n"
                    "Content-Type: application/dns-message\r\n"
                    "Content-Length: " +
                    std::to_string(dns_reply.size()) +
                    "\r\n"
                    "Connection: close\r\n\r\n";
                std::vector<std::uint8_t> resp(hdr.begin(), hdr.end());
                resp.insert(resp.end(), dns_reply.begin(), dns_reply.end());
                co_await asio::async_write(sock, asio::buffer(resp), asio::redirect_error(asio::use_awaitable, rec));
                co_return;
            },
                asio::detached);
        }
        co_return;
    };
    asio::co_spawn(srv_io, serve_fn(), asio::detached);
    std::thread srv_thread([&]() {
        srv_io.run();
    });

    asio::io_context client_io(1);
    veladns::curl_multi_asio curl(client_io);
    veladns::logger log(veladns::log_level::error);
    veladns::doh_upstream_counters counters;

    veladns::doh_upstream::spec spec;
    spec.id_ = veladns::doh_upstream_id::qihoo360_direct;
    spec.url_ = "http://127.0.0.1:" + std::to_string(port) + "/dns-query";
    spec.server_name_ = "";
    spec.via_auto_forward_ = false;
    spec.static_dial_ips_ = {"127.0.0.1"};

    veladns::doh_upstream upstream(std::move(spec), client_io, curl, nullptr, &counters, log);
    // Simulate a startup failure whose backoff window has already elapsed.
    upstream.fail_startup(veladns::doh_upstream::clock_type::now() - std::chrono::seconds(5));
    ASSERT_TRUE(upstream.is_in_backoff());

    const auto query = veladns::build_query_packet(0x1234, "example.com.", veladns::dns_type_a, veladns::dns_class_in, false, false, 512);
    const auto res = run_coro(client_io, [&]() {
        return upstream.async_exchange(query, true);
    });

    curl.stop();
    stop_srv.store(true);
    asio::post(srv_io, [&]() {
        std::error_code ec;
        acc.close(ec);
    });
    srv_thread.join();

    ASSERT_TRUE(res.ok_);
    ASSERT_TRUE(!upstream.is_in_backoff());
    veladns::response_info info;
    ASSERT_TRUE(veladns::inspect_response(res.response_, veladns::dns_type_a, info));
    ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
    ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
    ASSERT_EQ(info.ipv4_answers_[0], ((1u << 24) | (2u << 16) | (3u << 8) | 4u));
}
