#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <asio.hpp>

#include "cidr_set.hpp"
#include "config.hpp"
#include "dns_router.hpp"
#include "dns_server.hpp"
#include "dns_wire.hpp"
#include "domain_rules.hpp"
#include "logger.hpp"
#include "metrics.hpp"
#include "rule_publisher.hpp"
#include "tcp_dns_client.hpp"
#include "test_harness.hpp"
#include "unbound_client.hpp"

namespace {

std::uint16_t pick_free_port() {
    asio::io_context io(1);
    asio::ip::tcp::acceptor acc(io, asio::ip::tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
    const std::uint16_t port = acc.local_endpoint().port();
    std::error_code ec;
    acc.close(ec);
    return port;
}

std::vector<std::uint8_t> udp_exchange(std::uint16_t port, const std::vector<std::uint8_t>& query) {
    const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
    ASSERT_TRUE(fd >= 0);
    struct timeval tv{3, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    const ssize_t sent = ::sendto(fd, query.data(), query.size(), 0, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    ASSERT_EQ(sent, static_cast<ssize_t>(query.size()));

    std::vector<std::uint8_t> reply(2048);
    const ssize_t n = ::recvfrom(fd, reply.data(), reply.size(), 0, nullptr, nullptr);
    ::close(fd);
    ASSERT_TRUE(n >= 12);
    reply.resize(static_cast<std::size_t>(n));
    return reply;
}

std::vector<std::uint8_t> tcp_dns_exchange(std::uint16_t port, const std::vector<std::uint8_t>& query) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_TRUE(fd >= 0);
    struct timeval tv{3, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    ASSERT_EQ(::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)), 0);

    std::vector<std::uint8_t> framed;
    framed.push_back(static_cast<std::uint8_t>((query.size() >> 8) & 0xFFu));
    framed.push_back(static_cast<std::uint8_t>(query.size() & 0xFFu));
    framed.insert(framed.end(), query.begin(), query.end());
    ASSERT_EQ(::send(fd, framed.data(), framed.size(), 0), static_cast<ssize_t>(framed.size()));

    std::array<std::uint8_t, 2> len_buf{};
    ASSERT_EQ(::recv(fd, len_buf.data(), 2, MSG_WAITALL), 2);
    const std::uint16_t rlen = static_cast<std::uint16_t>((static_cast<std::uint16_t>(len_buf[0]) << 8) | len_buf[1]);
    std::vector<std::uint8_t> reply(rlen);
    ASSERT_EQ(::recv(fd, reply.data(), rlen, MSG_WAITALL), static_cast<ssize_t>(rlen));
    ::close(fd);
    return reply;
}

std::string http_get(std::uint16_t port, const std::string& path) {
    const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_TRUE(fd >= 0);
    struct timeval tv{3, 0};
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    ASSERT_EQ(::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)), 0);

    const std::string req = "GET " + path + " HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    ASSERT_EQ(::send(fd, req.data(), req.size(), 0), static_cast<ssize_t>(req.size()));

    std::string resp;
    char buf[1024];
    while (true) {
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) {
            break;
        }
        resp.append(buf, static_cast<std::size_t>(n));
    }
    ::close(fd);
    return resp;
}

// Persistent RFC 7766 mock Mihomo TCP DNS server answering 198.18.0.42 for any A query.
class mock_mihomo_tcp final {
public:
    mock_mihomo_tcp() :
        io_(1),
        acc_(io_, asio::ip::tcp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0)),
        port_(acc_.local_endpoint().port()) {
        asio::co_spawn(io_, accept_loop(), asio::detached);
        thread_ = std::thread([this]() {
            io_.run();
        });
    }

    ~mock_mihomo_tcp() {
        stop();
    }

    [[nodiscard]] std::uint16_t port() const noexcept {
        return port_;
    }

    [[nodiscard]] int accept_count() const noexcept {
        return accept_count_.load();
    }

    void stop() {
        if (stopped_.exchange(true)) {
            return;
        }
        asio::post(io_, [this]() {
            std::error_code ec;
            acc_.close(ec);
            for (const auto& s : active_) {
                veladns::close_tcp_socket(*s);
            }
            active_.clear();
        });
        if (thread_.joinable()) {
            thread_.join();
        }
    }

private:
    asio::awaitable<void> accept_loop() {
        while (!stopped_) {
            std::error_code ec;
            auto sock = co_await acc_.async_accept(asio::redirect_error(asio::use_awaitable, ec));
            if (ec) {
                break;
            }
            accept_count_.fetch_add(1);
            auto shared = std::make_shared<asio::ip::tcp::socket>(std::move(sock));
            active_.push_back(shared);
            asio::co_spawn(io_, serve_client(std::move(shared)), asio::detached);
        }
        co_return;
    }

    asio::awaitable<void> serve_client(std::shared_ptr<asio::ip::tcp::socket> sock) {
        std::error_code ec;
        while (!stopped_) {
            std::array<std::uint8_t, 2> lbuf{};
            co_await asio::async_read(*sock, asio::buffer(lbuf), asio::redirect_error(asio::use_awaitable, ec));
            if (ec) {
                break;
            }
            const std::uint16_t len = static_cast<std::uint16_t>((static_cast<std::uint16_t>(lbuf[0]) << 8) | lbuf[1]);
            std::vector<std::uint8_t> req(len);
            co_await asio::async_read(*sock, asio::buffer(req), asio::redirect_error(asio::use_awaitable, ec));
            if (ec) {
                break;
            }
            veladns::parsed_query pq;
            if (!veladns::parse_query(req, pq)) {
                break;
            }
            std::vector<std::uint8_t> reply = veladns::build_empty_reply(pq, req, veladns::dns_rcode_noerror);
            reply.resize(pq.question_end_);
            reply[6] = 0;
            reply[7] = 1;  // ANCOUNT=1
            reply[10] = 0;
            reply[11] = 0;  // ARCOUNT=0
            if (pq.qtype_ == veladns::dns_type_aaaa) {
                reply.insert(reply.end(), {0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x10,
                                           0xFD, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x42});
            } else {
                reply.insert(reply.end(), {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x04, 198, 18, 0, 42});
            }

            std::vector<std::uint8_t> framed;
            framed.push_back(static_cast<std::uint8_t>((reply.size() >> 8) & 0xFFu));
            framed.push_back(static_cast<std::uint8_t>(reply.size() & 0xFFu));
            framed.insert(framed.end(), reply.begin(), reply.end());
            co_await asio::async_write(*sock, asio::buffer(framed), asio::redirect_error(asio::use_awaitable, ec));
            if (ec) {
                break;
            }
        }
        veladns::close_tcp_socket(*sock);
        co_return;
    }

    asio::io_context io_;
    asio::ip::tcp::acceptor acc_;
    std::uint16_t port_{0};
    std::atomic<bool> stopped_{false};
    std::atomic<int> accept_count_{0};
    std::vector<std::shared_ptr<asio::ip::tcp::socket>> active_{};
    std::thread thread_{};
};

}  // namespace

VELADNS_TEST(single_thread_server_routing_admin_reload_and_tcp_reuse) {
    mock_mihomo_tcp mock_mihomo;

    veladns::config cfg;
    cfg.listen_addr_ = "127.0.0.1";
    cfg.main_port_ = pick_free_port();
    cfg.secure_port_ = pick_free_port();
    cfg.metrics_port_ = pick_free_port();
    cfg.auto_enabled_ = true;
    cfg.auto_host_ = "127.0.0.1";
    cfg.auto_port_ = mock_mihomo.port();
    cfg.level_ = veladns::log_level::error;

    auto cn_cidrs = std::make_shared<veladns::cidr_set>();
    std::string err;
    ASSERT_TRUE(cn_cidrs->load_text("223.5.5.0/24\n", err));
    auto priv_domains = veladns::build_private_domains_matcher();

    auto bundled_proxy = std::make_shared<veladns::domain_matcher>();
    ASSERT_TRUE(bundled_proxy->add_rule("full:bundled-proxy.test", err));

    auto init_user_proxy = std::make_shared<veladns::domain_matcher>();
    ASSERT_TRUE(init_user_proxy->add_rule("full:fakeip-first.test", err));
    auto init_rules = std::make_shared<veladns::rule_snapshot>();
    init_rules->direct_domains_ = std::make_shared<veladns::domain_matcher>();
    init_rules->user_proxy_domains_ = init_user_proxy;

    veladns::logger log(veladns::log_level::error);
    veladns::metrics_registry metrics;
    asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);

    veladns::dns_router router(io, cfg, cn_cidrs, priv_domains, bundled_proxy, init_rules, metrics, log, false);
    ASSERT_TRUE(router.init(err));

    veladns::dns_server server(io, cfg, router, metrics);
    ASSERT_TRUE(server.bind(err));
    server.serve();

    std::thread reactor_thread([&]() {
        io.run();
    });

    // 1. Admin HTTP on :metrics_port_.
    const std::string ready = http_get(cfg.metrics_port_, "/readyz");
    ASSERT_TRUE(ready.find("HTTP/1.1 200 OK\r\n") == 0);
    ASSERT_TRUE(ready.find("\r\n\r\nok\n") != std::string::npos);

    // 2. Rejected HTTPS, ANY, private domains on :main_port_ (UDP + TCP).
    {
        auto rep = udp_exchange(cfg.main_port_, veladns::build_query_packet(2, "example.com", veladns::dns_type_https));
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_https, info));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
        ASSERT_EQ(info.ancount_, static_cast<std::uint16_t>(0));
    }
    {
        auto rep = udp_exchange(cfg.main_port_, veladns::build_query_packet(3, "example.com", veladns::dns_type_any));
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_any, info));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_refused);
    }
    {
        auto rep = tcp_dns_exchange(cfg.main_port_, veladns::build_query_packet(4, "router.lan", veladns::dns_type_a));
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_a, info));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_nxdomain);
    }

    // 3. Both user and bundled proxy domains route A and AAAA directly to mock Mihomo (198.18.0.42 / fdfe:dcba:9876::42).
    for (const char* domain : {"fakeip-first.test", "bundled-proxy.test"}) {
        auto rep = udp_exchange(cfg.main_port_, veladns::build_query_packet(6, domain, veladns::dns_type_a));
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_a, info));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
        ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
        ASSERT_EQ(info.ipv4_answers_[0], ((198u << 24) | (18u << 16) | 42u));

        auto rep6 = udp_exchange(cfg.main_port_, veladns::build_query_packet(16, domain, veladns::dns_type_aaaa));
        veladns::response_info info6;
        ASSERT_TRUE(veladns::inspect_response(rep6, veladns::dns_type_aaaa, info6));
        ASSERT_EQ(info6.rcode_, veladns::dns_rcode_noerror);
        ASSERT_TRUE(info6.has_wanted_answer_);
        ASSERT_EQ(info6.ancount_, static_cast<std::uint16_t>(1));
    }

    // 4. Direct rule snapshot hot-reload (user rules only; bundled proxy rules remain intact).
    auto next_user_proxy = std::make_shared<veladns::domain_matcher>();
    ASSERT_TRUE(next_user_proxy->add_rule("full:fakeip-first.test", err));
    ASSERT_TRUE(next_user_proxy->add_rule("full:hot-reload.test", err));
    auto next_rules = std::make_shared<veladns::rule_snapshot>();
    next_rules->direct_domains_ = init_rules->direct_domains_;
    next_rules->user_proxy_domains_ = next_user_proxy;

    std::atomic<bool> updated{false};
    asio::post(io, [&]() {
        router.update_rules(next_rules);
        updated.store(true);
    });
    while (!updated.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }

    for (int i = 0; i < 5; ++i) {
        auto rep = udp_exchange(cfg.main_port_, veladns::build_query_packet(static_cast<std::uint16_t>(10 + i), "hot-reload.test", veladns::dns_type_a));
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_a, info));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
        ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
        ASSERT_EQ(info.ipv4_answers_[0], ((198u << 24) | (18u << 16) | 42u));
    }

    // Verify persistent TCP connection reuse across all 7 Mihomo queries (single TCP connection).
    ASSERT_EQ(mock_mihomo.accept_count(), 1);

    // 5. Prometheus metrics reflect queries.
    const std::string prom = http_get(cfg.metrics_port_, "/metrics");
    ASSERT_TRUE(prom.find("HTTP/1.1 200 OK\r\n") == 0);
    ASSERT_TRUE(prom.find("veladns_decisions_total{decision=\"proxy\"} 7\n") != std::string::npos);

    // 6. Keep an idle TCP client open to verify direct-disconnect shutdown completes immediately.
    const int idle_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_TRUE(idle_fd >= 0);
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(cfg.main_port_);
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    ASSERT_EQ(::connect(idle_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)), 0);

    const auto stop_begin = std::chrono::steady_clock::now();
    asio::post(io, [&]() {
        server.stop();
    });
    reactor_thread.join();
    const auto stop_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - stop_begin).count();
    ::close(idle_fd);
    ASSERT_TRUE(stop_ms < 2000);
}

VELADNS_TEST(server_proxy_fail_closed_without_auto_forward) {
    veladns::config cfg;
    cfg.listen_addr_ = "127.0.0.1";
    cfg.main_port_ = pick_free_port();
    cfg.secure_port_ = pick_free_port();
    cfg.metrics_port_ = pick_free_port();
    cfg.auto_enabled_ = false;
    cfg.level_ = veladns::log_level::error;

    auto cn_cidrs = std::make_shared<veladns::cidr_set>();
    auto priv_domains = veladns::build_private_domains_matcher();
    auto bundled_proxy = std::make_shared<veladns::domain_matcher>();
    auto init_user_proxy = std::make_shared<veladns::domain_matcher>();
    std::string err;
    ASSERT_TRUE(init_user_proxy->add_rule("full:blocked-proxy.test", err));
    auto init_rules = std::make_shared<veladns::rule_snapshot>();
    init_rules->direct_domains_ = std::make_shared<veladns::domain_matcher>();
    init_rules->user_proxy_domains_ = init_user_proxy;

    veladns::logger log(veladns::log_level::error);
    veladns::metrics_registry metrics;
    asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);

    veladns::dns_router router(io, cfg, cn_cidrs, priv_domains, bundled_proxy, init_rules, metrics, log, false);
    ASSERT_TRUE(router.init(err));

    veladns::dns_server server(io, cfg, router, metrics);
    ASSERT_TRUE(server.bind(err));
    server.serve();

    std::thread reactor_thread([&]() {
        io.run();
    });

    auto rep = udp_exchange(cfg.main_port_, veladns::build_query_packet(77, "blocked-proxy.test", veladns::dns_type_a));
    veladns::response_info info;
    ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_a, info));
    ASSERT_EQ(info.rcode_, veladns::dns_rcode_servfail);
    ASSERT_EQ(info.ancount_, static_cast<std::uint16_t>(0));

    const std::string prom = http_get(cfg.metrics_port_, "/metrics");
    ASSERT_TRUE(prom.find("veladns_decisions_total{decision=\"proxy_unavailable\"} 1\n") != std::string::npos);

    asio::post(io, [&]() {
        server.stop();
    });
    reactor_thread.join();
}

VELADNS_TEST(server_bind_failure_reports_error) {
    veladns::config cfg;
    cfg.listen_addr_ = "not-an-ip-address";
    cfg.main_port_ = pick_free_port();
    cfg.secure_port_ = pick_free_port();
    cfg.metrics_port_ = pick_free_port();
    cfg.level_ = veladns::log_level::error;

    auto cn_cidrs = std::make_shared<veladns::cidr_set>();
    auto priv_domains = veladns::build_private_domains_matcher();
    auto bundled_proxy = std::make_shared<veladns::domain_matcher>();
    auto init_rules = std::make_shared<veladns::rule_snapshot>();
    veladns::logger log(veladns::log_level::error);
    veladns::metrics_registry metrics;
    asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);

    veladns::dns_router router(io, cfg, cn_cidrs, priv_domains, bundled_proxy, init_rules, metrics, log, false);
    veladns::dns_server server(io, cfg, router, metrics);
    std::string err;
    ASSERT_FALSE(server.bind(err));
    ASSERT_FALSE(err.empty());
}

VELADNS_TEST(tcp_dns_client_pipelined_concurrent_reuse) {
    mock_mihomo_tcp mock_mihomo;

    asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);
    veladns::tcp_dns_client client(io, "127.0.0.1", mock_mihomo.port());

    constexpr int count = 8;
    int ok_count = 0;
    std::array<std::uint16_t, count> returned_ids{};

    for (int i = 0; i < count; ++i) {
        asio::co_spawn(
            io,
            [&, i]() -> asio::awaitable<void> {
            const std::uint16_t orig_id = static_cast<std::uint16_t>(0x1000 + i);
            auto q = veladns::build_query_packet(orig_id, "pipe.test", veladns::dns_type_a);
            auto r = co_await client.async_exchange(std::move(q), std::chrono::milliseconds(2000));
            if (r.ok_ && r.response_.size() >= 12) {
                ok_count++;
                returned_ids[static_cast<std::size_t>(i)] = static_cast<std::uint16_t>((static_cast<std::uint16_t>(r.response_[0]) << 8) | r.response_[1]);
            }
            if (ok_count == count) {
                client.stop();
            }
            co_return;
        },
            asio::detached);
    }

    io.run();

    ASSERT_EQ(ok_count, count);
    ASSERT_EQ(mock_mihomo.accept_count(), 1);
    for (int i = 0; i < count; ++i) {
        ASSERT_EQ(returned_ids[static_cast<std::size_t>(i)], static_cast<std::uint16_t>(0x1000 + i));
    }
}

VELADNS_TEST(unbound_client_async_resolve_and_timeout_cancel) {
    // Local loopback UDP mock DNS server answering example.com -> 93.184.216.34 and dropping slow.example.net.
    asio::io_context srv_io(1);
    asio::ip::udp::socket udp(srv_io, asio::ip::udp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0));
    const std::uint16_t port = udp.local_endpoint().port();
    std::atomic<bool> stop_srv{false};

    asio::co_spawn(
        srv_io,
        [&]() -> asio::awaitable<void> {
        std::vector<std::uint8_t> buf(2048);
        asio::ip::udp::endpoint remote;
        while (!stop_srv.load()) {
            std::error_code ec;
            const std::size_t n = co_await udp.async_receive_from(asio::buffer(buf), remote, asio::redirect_error(asio::use_awaitable, ec));
            if (ec) {
                break;
            }
            veladns::parsed_query pq;
            if (!veladns::parse_query(std::span<const std::uint8_t>(buf.data(), n), pq)) {
                continue;
            }
            if (pq.qname_ == "slow.example.net") {
                continue;  // intentionally drop to exercise ub_cancel on timeout
            }
            auto reply = veladns::build_empty_reply(pq, std::span<const std::uint8_t>(buf.data(), n), veladns::dns_rcode_noerror);
            reply.resize(pq.question_end_);
            reply[6] = 0;
            reply[7] = 1;
            reply[10] = 0;
            reply[11] = 0;
            reply.insert(reply.end(), {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 93, 184, 216, 34});
            co_await udp.async_send_to(asio::buffer(reply), remote, asio::redirect_error(asio::use_awaitable, ec));
        }
        co_return;
    },
        asio::detached);
    std::thread srv_thread([&]() {
        srv_io.run();
    });

    asio::io_context client_io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);
    veladns::logger log(veladns::log_level::error);
    veladns::unbound_client ub(client_io, log);
    veladns::unbound_options opts;
    opts.validating_ = false;
    opts.forward_port_ = port;
    opts.msg_cache_mb_ = 1;
    opts.rrset_cache_mb_ = 2;
    std::string err;
    ASSERT_TRUE(ub.init(opts, err));

    veladns::unbound_result ok_res;
    veladns::unbound_result timeout_res;
    asio::co_spawn(
        client_io,
        [&]() -> asio::awaitable<void> {
        ok_res = co_await ub.async_resolve("example.com", veladns::dns_type_a, veladns::dns_class_in, std::chrono::milliseconds(3000));
        timeout_res = co_await ub.async_resolve("slow.example.net", veladns::dns_type_a, veladns::dns_class_in, std::chrono::milliseconds(80));
        ub.stop();
        co_return;
    },
        asio::detached);
    client_io.run();

    stop_srv.store(true);
    asio::post(srv_io, [&]() {
        std::error_code ec;
        udp.close(ec);
    });
    srv_thread.join();

    ASSERT_TRUE(ok_res.ok_);
    ASSERT_EQ(ok_res.rcode_, 0);
    ASSERT_TRUE(ok_res.havedata_);
    veladns::response_info info;
    ASSERT_TRUE(veladns::inspect_response(ok_res.answer_packet_, veladns::dns_type_a, info));
    ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
    ASSERT_EQ(info.ipv4_answers_[0], ((93u << 24) | (184u << 16) | (216u << 8) | 34u));

    ASSERT_FALSE(timeout_res.ok_);
    ASSERT_TRUE(timeout_res.timed_out_);
}

VELADNS_TEST(dns_router_offline_cn_overseas_fallback_and_singleflight) {
    struct mock_udp_dns final {
        struct record final {
            std::array<std::uint8_t, 4> ip{};
            std::uint32_t ttl{120};
            std::chrono::milliseconds delay{0};
        };

        mock_udp_dns(std::unordered_map<std::string, record> table) :
            table_(std::move(table)),
            io_(1),
            udp_(io_, asio::ip::udp::endpoint(asio::ip::make_address_v4("127.0.0.1"), 0)),
            port_(udp_.local_endpoint().port()) {
            asio::co_spawn(io_, serve_loop(), asio::detached);
            thread_ = std::thread([this]() {
                io_.run();
            });
        }

        ~mock_udp_dns() {
            stop();
        }

        void stop() {
            if (stopped_.exchange(true)) {
                return;
            }
            asio::post(io_, [this]() {
                std::error_code ec;
                udp_.close(ec);
            });
            if (thread_.joinable()) {
                thread_.join();
            }
        }

        asio::awaitable<void> serve_loop() {
            std::vector<std::uint8_t> buf(2048);
            asio::ip::udp::endpoint remote;
            while (!stopped_.load()) {
                std::error_code ec;
                const std::size_t n = co_await udp_.async_receive_from(asio::buffer(buf), remote, asio::redirect_error(asio::use_awaitable, ec));
                if (ec) {
                    break;
                }
                std::vector<std::uint8_t> raw(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n));
                const auto ep = remote;
                asio::co_spawn(
                    io_,
                    [this, raw = std::move(raw), ep]() -> asio::awaitable<void> {
                    veladns::parsed_query pq;
                    if (!veladns::parse_query(raw, pq)) {
                        co_return;
                    }
                    total_queries_.fetch_add(1);
                    if (pq.qname_ == "sf.example.com") {
                        sf_queries_.fetch_add(1);
                    }
                    const auto it = table_.find(pq.qname_);
                    if (it == table_.end()) {
                        auto reply = veladns::build_empty_reply(pq, raw, veladns::dns_rcode_nxdomain);
                        std::error_code sec;
                        co_await udp_.async_send_to(asio::buffer(reply), ep, asio::redirect_error(asio::use_awaitable, sec));
                        co_return;
                    }
                    if (it->second.delay.count() > 0) {
                        asio::steady_timer t(io_);
                        t.expires_after(it->second.delay);
                        std::error_code tec;
                        co_await t.async_wait(asio::redirect_error(asio::use_awaitable, tec));
                        if (stopped_.load()) {
                            co_return;
                        }
                    }
                    auto reply = veladns::build_empty_reply(pq, raw, veladns::dns_rcode_noerror);
                    reply.resize(pq.question_end_);
                    reply[6] = 0;
                    reply[7] = 1;
                    reply[10] = 0;
                    reply[11] = 0;
                    const std::uint32_t ttl = it->second.ttl;
                    const auto& ip = it->second.ip;
                    reply.insert(
                        reply.end(),
                        {0xC0,
                            0x0C,
                            0x00,
                            0x01,
                            0x00,
                            0x01,
                            static_cast<std::uint8_t>((ttl >> 24) & 0xFFu),
                            static_cast<std::uint8_t>((ttl >> 16) & 0xFFu),
                            static_cast<std::uint8_t>((ttl >> 8) & 0xFFu),
                            static_cast<std::uint8_t>(ttl & 0xFFu),
                            0x00,
                            0x04,
                            ip[0],
                            ip[1],
                            ip[2],
                            ip[3]});
                    std::error_code sec;
                    co_await udp_.async_send_to(asio::buffer(reply), ep, asio::redirect_error(asio::use_awaitable, sec));
                    co_return;
                },
                    asio::detached);
            }
            co_return;
        }

        std::unordered_map<std::string, record> table_;
        asio::io_context io_;
        asio::ip::udp::socket udp_;
        std::uint16_t port_{0};
        std::atomic<bool> stopped_{false};
        std::atomic<int> total_queries_{0};
        std::atomic<int> sf_queries_{0};
        std::thread thread_{};
    };

    mock_udp_dns mock_rec({
        {"cn.example.com", {{223, 5, 5, 5}, 120, std::chrono::milliseconds(0)}},
        {"global.example.com", {{93, 184, 216, 34}, 120, std::chrono::milliseconds(0)}},
        {"fallback.example.com", {{93, 184, 216, 34}, 300, std::chrono::milliseconds(0)}},
    });
    mock_udp_dns mock_sec({
        {"global.example.com", {{93, 184, 216, 34}, 120, std::chrono::milliseconds(0)}},
        {"fallback.example.com", {{93, 184, 216, 34}, 300, std::chrono::milliseconds(0)}},
        {"sf.example.com", {{1, 1, 1, 1}, 120, std::chrono::milliseconds(80)}},
    });
    mock_mihomo_tcp mock_mihomo;

    veladns::config cfg;
    cfg.listen_addr_ = "127.0.0.1";
    cfg.main_port_ = pick_free_port();
    cfg.secure_port_ = pick_free_port();
    cfg.metrics_port_ = pick_free_port();
    cfg.auto_enabled_ = true;
    cfg.auto_host_ = "127.0.0.1";
    cfg.auto_port_ = mock_mihomo.port();
    cfg.level_ = veladns::log_level::error;

    auto cn_cidrs = std::make_shared<veladns::cidr_set>();
    std::string err;
    ASSERT_TRUE(cn_cidrs->load_text("223.5.5.0/24\n", err));
    auto priv_domains = veladns::build_private_domains_matcher();
    auto bundled_proxy = std::make_shared<veladns::domain_matcher>();
    auto init_rules = std::make_shared<veladns::rule_snapshot>();
    init_rules->direct_domains_ = std::make_shared<veladns::domain_matcher>();
    init_rules->user_proxy_domains_ = std::make_shared<veladns::domain_matcher>();

    veladns::logger log(veladns::log_level::error);
    veladns::metrics_registry metrics;
    asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);

    veladns::dns_router router(io, cfg, cn_cidrs, priv_domains, bundled_proxy, init_rules, metrics, log, false);
    ASSERT_TRUE(router.init_with_upstreams(mock_sec.port_, mock_rec.port_, false, err));

    // A. Unknown CN domain -> returns domestic IP directly without touching secure resolver or Mihomo.
    std::vector<std::uint8_t> cn_reply;
    // B. Unknown overseas domain -> validated via secure resolver, then forwarded to Mihomo fake-IP.
    std::vector<std::uint8_t> global_reply;
    // C. Overseas domain with Mihomo down -> reuses validated real IP with TTL clamped to 5s.
    std::vector<std::uint8_t> fallback_reply;
    // D. Concurrent cold queries for sf.example.test -> singleflight deduplicates to 1 upstream query.
    constexpr int sf_concurrency = 4;
    std::array<std::vector<std::uint8_t>, sf_concurrency> sf_replies{};

    asio::co_spawn(
        io,
        [&]() -> asio::awaitable<void> {
        cn_reply = co_await router.handle_dns_request(
            veladns::build_query_packet(0x0101, "cn.example.com", veladns::dns_type_a), false, true);
        ASSERT_EQ(mock_sec.total_queries_.load(), 0);
        ASSERT_EQ(mock_mihomo.accept_count(), 0);

        global_reply = co_await router.handle_dns_request(
            veladns::build_query_packet(0x0102, "global.example.com", veladns::dns_type_a), false, true);

        mock_mihomo.stop();
        fallback_reply = co_await router.handle_dns_request(
            veladns::build_query_packet(0x0103, "fallback.example.com", veladns::dns_type_a), false, true);

        // Launch 4 concurrent cold secure lookups for sf.example.com.
        int remaining = sf_concurrency;
        asio::steady_timer done(io);
        done.expires_at(std::chrono::steady_clock::time_point::max());
        for (int i = 0; i < sf_concurrency; ++i) {
            asio::co_spawn(
                io,
                [&, i]() -> asio::awaitable<void> {
                sf_replies[static_cast<std::size_t>(i)] = co_await router.handle_dns_request(
                    veladns::build_query_packet(static_cast<std::uint16_t>(0x0200 + i), "sf.example.com", veladns::dns_type_a),
                    true,
                    true);
                if (--remaining == 0) {
                    done.cancel();
                }
                co_return;
            },
                asio::detached);
        }
        std::error_code ec;
        co_await done.async_wait(asio::redirect_error(asio::use_awaitable, ec));

        router.stop();
        co_return;
    },
        asio::detached);

    io.run();

    // Verify A: domestic CN answer.
    {
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(cn_reply, veladns::dns_type_a, info));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
        ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
        ASSERT_EQ(info.ipv4_answers_[0], ((223u << 24) | (5u << 16) | (5u << 8) | 5u));
    }

    // Verify B: overseas fake-IP answer (198.18.0.42).
    {
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(global_reply, veladns::dns_type_a, info));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
        ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
        ASSERT_EQ(info.ipv4_answers_[0], ((198u << 24) | (18u << 16) | 42u));
    }

    // Verify C: Mihomo down fallback reuses validated real IP (93.184.216.34) with TTL clamped to 5s.
    {
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(fallback_reply, veladns::dns_type_a, info));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
        ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
        ASSERT_EQ(info.ipv4_answers_[0], ((93u << 24) | (184u << 16) | (216u << 8) | 34u));
        ASSERT_TRUE(info.has_ttl_);
        ASSERT_EQ(info.min_ttl_, 5u);
    }

    // Verify D: singleflight deduplicated all 4 concurrent cold lookups into 1 upstream query.
    ASSERT_EQ(mock_sec.sf_queries_.load(), 1);
    for (int i = 0; i < sf_concurrency; ++i) {
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(sf_replies[static_cast<std::size_t>(i)], veladns::dns_type_a, info));
        ASSERT_EQ(info.id_, static_cast<std::uint16_t>(0x0200 + i));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
        ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
        ASSERT_EQ(info.ipv4_answers_[0], ((1u << 24) | (1u << 16) | (1u << 8) | 1u));
    }

    ASSERT_EQ(metrics.decisions_[static_cast<std::size_t>(veladns::decision_kind::classified_domestic)], 1u);
    ASSERT_EQ(metrics.decisions_[static_cast<std::size_t>(veladns::decision_kind::classified_overseas)], 2u);
    ASSERT_EQ(metrics.decisions_[static_cast<std::size_t>(veladns::decision_kind::fakeip_answer)], 1u);
    ASSERT_EQ(metrics.decisions_[static_cast<std::size_t>(veladns::decision_kind::fallback_reuse_real)], 1u);
}
