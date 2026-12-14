#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>

#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <exception>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <asio.hpp>
#include <asio/experimental/awaitable_operators.hpp>

#include "cidr_set.hpp"
#include "config.hpp"
#include "dns_router.hpp"
#include "dns_server.hpp"
#include "dns_wire.hpp"
#include "domain_rules.hpp"
#include "hosts_matcher.hpp"
#include "logger.hpp"
#include "metrics.hpp"
#include "rule_publisher.hpp"
#include "tcp_dns_client.hpp"
#include "test_harness.hpp"
#include "unbound_client.hpp"

namespace {

std::jthread run_server(asio::io_context& io, veladns::dns_server& server) {
    return std::jthread([&](std::stop_token stop) {
        std::stop_callback shutdown(stop, [&]() {
            asio::post(io, [&]() {
                server.stop();
            });
        });
        io.run();
    });
}

template <typename Service, typename Test>
void run_async_case(asio::io_context& io, Service& service, Test test) {
    std::exception_ptr failure;
    asio::co_spawn(io, std::move(test), [&](std::exception_ptr ep) {
        failure = ep;
        service.stop();
    });
    io.run();
    if (failure) {
        std::rethrow_exception(failure);
    }
}

using concurrent_replies = std::array<std::vector<std::uint8_t>, 4>;

asio::awaitable<concurrent_replies> concurrent_lookups(veladns::dns_router& router, std::string_view name, std::uint16_t first_id, bool secure_listener) {
    using namespace asio::experimental::awaitable_operators;
    concurrent_replies replies;
    auto lookup = [&](std::size_t i) -> asio::awaitable<void> {
        auto query = veladns::build_query_packet(static_cast<std::uint16_t>(first_id + i), name, veladns::dns_type_a);
        replies[i] = co_await router.handle_dns_request(std::move(query), secure_listener, true);
    };
    co_await (lookup(0) && lookup(1) && lookup(2) && lookup(3));
    co_return replies;
}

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

// Persistent RFC 7766 mock Mihomo TCP DNS server answering 198.18.0.42 / fdfe:dcba:9876::42.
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

    [[nodiscard]] int query_count() const noexcept {
        return query_count_.load();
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
            query_count_.fetch_add(1);
            std::vector<std::uint8_t> reply = veladns::build_empty_reply(pq, req, veladns::dns_rcode_noerror);
            reply.resize(pq.question_end_);
            reply[6] = 0;
            reply[7] = 1;  // ANCOUNT=1
            reply[10] = 0;
            reply[11] = 0;  // ARCOUNT=0
            if (pq.qtype_ == veladns::dns_type_aaaa) {
                reply.insert(reply.end(), {0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x10, 0xFD, 0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x42});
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
    std::atomic<int> query_count_{0};
    std::vector<std::shared_ptr<asio::ip::tcp::socket>> active_{};
    std::thread thread_{};
};

class mock_udp_dns final {
public:
    struct record final {
        std::vector<std::array<std::uint8_t, 4>> ip4s_{};
        std::vector<std::array<std::uint8_t, 16>> ip6s_{};
        std::uint32_t ttl_{120};
        std::chrono::milliseconds delay_{0};
        bool force_servfail_{false};
        bool cname_with_authority_{false};
    };

    explicit mock_udp_dns(std::unordered_map<std::string, record> table) :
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

    [[nodiscard]] std::uint16_t port() const noexcept {
        return port_;
    }

    [[nodiscard]] int total_queries() const noexcept {
        return total_queries_.load();
    }

    [[nodiscard]] int count_for(const std::string& qname) const noexcept {
        if (const auto it = counts_.find(qname); it != counts_.end()) {
            return it->second.load();
        }
        return 0;
    }

    void reset_counts() noexcept {
        total_queries_.store(0);
        for (auto& [k, v] : counts_) {
            v.store(0);
        }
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

private:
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
                if (auto cit = counts_.find(pq.qname_); cit != counts_.end()) {
                    cit->second.fetch_add(1);
                }

                const auto it = table_.find(pq.qname_);
                if (it == table_.end()) {
                    auto reply = veladns::build_empty_reply(pq, raw, veladns::dns_rcode_nxdomain);
                    std::error_code sec;
                    co_await udp_.async_send_to(asio::buffer(reply), ep, asio::redirect_error(asio::use_awaitable, sec));
                    co_return;
                }
                if (it->second.delay_.count() > 0) {
                    asio::steady_timer t(io_);
                    t.expires_after(it->second.delay_);
                    std::error_code tec;
                    co_await t.async_wait(asio::redirect_error(asio::use_awaitable, tec));
                    if (stopped_.load()) {
                        co_return;
                    }
                }
                if (it->second.force_servfail_) {
                    auto reply = veladns::build_empty_reply(pq, raw, veladns::dns_rcode_servfail);
                    std::error_code sec;
                    co_await udp_.async_send_to(asio::buffer(reply), ep, asio::redirect_error(asio::use_awaitable, sec));
                    co_return;
                }

                if (it->second.cname_with_authority_ && pq.qtype_ == veladns::dns_type_a && !it->second.ip4s_.empty()) {
                    auto reply = veladns::build_empty_reply(pq, raw, veladns::dns_rcode_noerror);
                    reply.resize(pq.question_end_);
                    reply[6] = 0;
                    reply[7] = static_cast<std::uint8_t>(1 + it->second.ip4s_.size());
                    reply[8] = 0;
                    reply[9] = 1;
                    reply[10] = 0;
                    reply[11] = 0;

                    const std::size_t cname_off = reply.size() + 12;
                    const std::vector<std::uint8_t> target = {4, 'e', 'd', 'g', 'e', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
                    reply.insert(reply.end(), {0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, static_cast<std::uint8_t>(target.size())});
                    reply.insert(reply.end(), target.begin(), target.end());
                    const std::uint8_t ptr_hi = static_cast<std::uint8_t>(0xC0u | ((cname_off >> 8) & 0x3Fu));
                    const std::uint8_t ptr_lo = static_cast<std::uint8_t>(cname_off & 0xFFu);
                    const std::uint32_t ttl = it->second.ttl_;
                    for (const auto& ip : it->second.ip4s_) {
                        reply.insert(
                            reply.end(),
                            {ptr_hi,
                                ptr_lo,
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
                    }
                    reply.insert(reply.end(), {ptr_hi, ptr_lo, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x02, ptr_hi, ptr_lo});
                    std::error_code sec;
                    co_await udp_.async_send_to(asio::buffer(reply), ep, asio::redirect_error(asio::use_awaitable, sec));
                    co_return;
                }

                std::vector<std::uint8_t> reply;
                if (pq.qtype_ == veladns::dns_type_a && !it->second.ip4s_.empty()) {
                    reply = veladns::build_a_reply(pq, raw, it->second.ip4s_, it->second.ttl_);
                } else if (pq.qtype_ == veladns::dns_type_aaaa && !it->second.ip6s_.empty()) {
                    reply = veladns::build_aaaa_reply(pq, raw, it->second.ip6s_, it->second.ttl_);
                } else {
                    reply = veladns::build_empty_reply(pq, raw, veladns::dns_rcode_noerror);
                }
                std::error_code sec;
                co_await udp_.async_send_to(asio::buffer(reply), ep, asio::redirect_error(asio::use_awaitable, sec));
                co_return;
            },
                asio::detached);
        }
        co_return;
    }

    std::unordered_map<std::string, record> table_;
    std::unordered_map<std::string, std::atomic<int>> counts_{[this]() {
        std::unordered_map<std::string, std::atomic<int>> m;
        for (const auto& [k, _] : table_) {
            m.try_emplace(k, 0);
        }
        return m;
    }()};
    asio::io_context io_;
    asio::ip::udp::socket udp_;
    std::uint16_t port_{0};
    std::atomic<bool> stopped_{false};
    std::atomic<int> total_queries_{0};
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
    cfg.ipv6_ = veladns::ipv6_mode::yes;
    cfg.level_ = veladns::log_level::error;

    veladns::cidr_set cn_cidrs;
    std::string err;
    ASSERT_TRUE(cn_cidrs.load_text("223.5.5.0/24\n", err));
    const auto priv_domains = veladns::build_private_domains_matcher();
    veladns::domain_matcher bundled_direct;
    veladns::domain_matcher bundled_proxy;
    ASSERT_TRUE(bundled_proxy.add_rule("full:bundled-proxy.test", err));

    auto init_user_proxy = std::make_shared<veladns::domain_matcher>();
    ASSERT_TRUE(init_user_proxy->add_rule("full:fakeip-first.test", err));
    auto init_rules = std::make_shared<veladns::rule_snapshot>();
    init_rules->hosts_ = std::make_shared<veladns::hosts_matcher>();
    init_rules->direct_domains_ = std::make_shared<veladns::domain_matcher>();
    init_rules->realip_domains_ = std::make_shared<veladns::domain_matcher>();
    init_rules->user_proxy_domains_ = init_user_proxy;

    veladns::logger log(veladns::log_level::error);
    veladns::metrics_registry metrics;
    asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);

    veladns::dns_router router(io, cfg, {cn_cidrs, priv_domains, bundled_direct, bundled_proxy}, init_rules, metrics, log, false);
    ASSERT_TRUE(router.init(err));

    veladns::dns_server server(io, cfg, router, metrics);
    ASSERT_TRUE(server.bind(err));
    server.serve();

    auto reactor_thread = run_server(io, server);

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
    next_rules->hosts_ = init_rules->hosts_;
    next_rules->direct_domains_ = init_rules->direct_domains_;
    next_rules->realip_domains_ = init_rules->realip_domains_;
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

    // Verify persistent TCP connection reuse across all 9 Mihomo queries (single TCP connection).
    ASSERT_EQ(mock_mihomo.accept_count(), 1);

    // 5. Prometheus metrics reflect queries.
    const std::string prom = http_get(cfg.metrics_port_, "/metrics");
    ASSERT_TRUE(prom.find("HTTP/1.1 200 OK\r\n") == 0);
    ASSERT_TRUE(prom.find("veladns_decisions_total{decision=\"proxy\"} 9\n") != std::string::npos);

    // 6. Keep an idle TCP client open to verify direct-disconnect shutdown completes immediately.
    const int idle_fd = ::socket(AF_INET, SOCK_STREAM, 0);
    ASSERT_TRUE(idle_fd >= 0);
    struct sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(cfg.main_port_);
    ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
    ASSERT_EQ(::connect(idle_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)), 0);

    const auto stop_begin = std::chrono::steady_clock::now();
    reactor_thread.request_stop();
    reactor_thread.join();
    const auto stop_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - stop_begin).count();
    ::close(idle_fd);
    ASSERT_TRUE(stop_ms < 2000);
}

VELADNS_TEST(server_proxy_fail_closed_when_auto_forward_unreachable) {
    veladns::config cfg;
    cfg.listen_addr_ = "127.0.0.1";
    cfg.main_port_ = pick_free_port();
    cfg.secure_port_ = pick_free_port();
    cfg.metrics_port_ = pick_free_port();
    cfg.auto_enabled_ = true;
    cfg.auto_host_ = "127.0.0.1";
    cfg.auto_port_ = pick_free_port();  // closed port -> Mihomo unreachable
    cfg.level_ = veladns::log_level::error;

    veladns::cidr_set cn_cidrs;
    const auto priv_domains = veladns::build_private_domains_matcher();
    veladns::domain_matcher bundled_direct;
    veladns::domain_matcher bundled_proxy;
    auto init_user_proxy = std::make_shared<veladns::domain_matcher>();
    std::string err;
    ASSERT_TRUE(init_user_proxy->add_rule("full:blocked-proxy.test", err));
    auto init_rules = std::make_shared<veladns::rule_snapshot>();
    init_rules->hosts_ = std::make_shared<veladns::hosts_matcher>();
    init_rules->direct_domains_ = std::make_shared<veladns::domain_matcher>();
    init_rules->realip_domains_ = std::make_shared<veladns::domain_matcher>();
    init_rules->user_proxy_domains_ = init_user_proxy;

    veladns::logger log(veladns::log_level::error);
    veladns::metrics_registry metrics;
    asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);

    veladns::dns_router router(io, cfg, {cn_cidrs, priv_domains, bundled_direct, bundled_proxy}, init_rules, metrics, log, false);
    ASSERT_TRUE(router.init(err));

    veladns::dns_server server(io, cfg, router, metrics);
    ASSERT_TRUE(server.bind(err));
    server.serve();

    auto reactor_thread = run_server(io, server);

    auto rep = udp_exchange(cfg.main_port_, veladns::build_query_packet(77, "blocked-proxy.test", veladns::dns_type_a));
    veladns::response_info info;
    ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_a, info));
    ASSERT_EQ(info.rcode_, veladns::dns_rcode_servfail);
    ASSERT_EQ(info.ancount_, static_cast<std::uint16_t>(0));

    const std::string prom = http_get(cfg.metrics_port_, "/metrics");
    ASSERT_TRUE(prom.find("veladns_decisions_total{decision=\"proxy_unavailable\"} 1\n") != std::string::npos);

    reactor_thread.request_stop();
    reactor_thread.join();
}

VELADNS_TEST(server_bind_failure_reports_error) {
    veladns::config cfg;
    cfg.listen_addr_ = "not-an-ip-address";
    cfg.main_port_ = pick_free_port();
    cfg.secure_port_ = pick_free_port();
    cfg.metrics_port_ = pick_free_port();
    cfg.level_ = veladns::log_level::error;

    veladns::cidr_set cn_cidrs;
    const auto priv_domains = veladns::build_private_domains_matcher();
    veladns::domain_matcher bundled_direct;
    veladns::domain_matcher bundled_proxy;
    auto init_rules = std::make_shared<veladns::rule_snapshot>();
    veladns::logger log(veladns::log_level::error);
    veladns::metrics_registry metrics;
    asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);

    veladns::dns_router router(io, cfg, {cn_cidrs, priv_domains, bundled_direct, bundled_proxy}, init_rules, metrics, log, false);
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
    int remaining = count;
    std::exception_ptr failure;
    for (int i = 0; i < count; ++i) {
        asio::co_spawn(
            io,
            [&, i]() -> asio::awaitable<void> {
            const auto id = static_cast<std::uint16_t>(0x1000 + i);
            auto q = veladns::build_query_packet(id, "pipe.test", veladns::dns_type_a);
            auto r = co_await client.async_exchange(std::move(q), std::chrono::milliseconds(2000));
            veladns::response_info info;
            ASSERT_TRUE(r.ok_ && veladns::inspect_response(r.response_, veladns::dns_type_a, info));
            ASSERT_EQ(info.id_, id);
        },
            [&](std::exception_ptr ep) {
            if (ep && !failure) {
                failure = ep;
            }
            if (--remaining == 0) {
                client.stop();
            }
        });
    }
    io.run();
    if (failure) {
        std::rethrow_exception(failure);
    }
    ASSERT_EQ(mock_mihomo.accept_count(), 1);
}

VELADNS_TEST(unbound_client_async_resolve_and_timeout_cancel) {
    mock_udp_dns upstream({
        {"example.com", {{{{93, 184, 216, 34}}}, {}, 60}},
        {"slow.example.net", {{{{93, 184, 216, 34}}}, {}, 60, std::chrono::milliseconds(200)}},
    });
    asio::io_context client_io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);
    veladns::logger log(veladns::log_level::error);
    veladns::unbound_client ub(client_io, log);
    veladns::unbound_options opts;
    opts.validating_ = false;
    opts.forward_port_ = upstream.port();
    opts.msg_cache_mb_ = 1;
    opts.rrset_cache_mb_ = 2;
    opts.serve_expired_ = false;
    std::string err;
    ASSERT_TRUE(ub.init(opts, err));

    veladns::unbound_result ok_res;
    veladns::unbound_result timeout_res;
    run_async_case(client_io, ub, [&]() -> asio::awaitable<void> {
        ok_res = co_await ub.async_resolve("example.com", veladns::dns_type_a, veladns::dns_class_in, std::chrono::milliseconds(3000));
        timeout_res = co_await ub.async_resolve("slow.example.net", veladns::dns_type_a, veladns::dns_class_in, std::chrono::milliseconds(80));
    });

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

VELADNS_TEST(dns_router_ttl_limits_are_independent_of_first_query_order) {
    mock_udp_dns upstream({
        {"first.example.com", {{{{223, 5, 5, 1}}}, {}, 86400}},
        {"second.example.com", {{{{223, 5, 5, 2}}}, {}, 86400}},
        {"third.example.com", {{{{223, 5, 5, 3}}}, {}, 86400}},
    });
    veladns::cidr_set cidrs;
    const auto priv = veladns::build_private_domains_matcher();
    const veladns::domain_matcher empty;
    const veladns::logger log(veladns::log_level::error);
    std::string error;
    ASSERT_TRUE(cidrs.load_text("223.5.5.0/24\n", error));
    for (bool secure_first : {true, false}) {
        asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);
        veladns::metrics_registry metrics;
        veladns::dns_router router(io, {}, {cidrs, priv, empty, empty}, nullptr, metrics, log, false);
        ASSERT_TRUE(router.init_with_upstreams(upstream.port(), upstream.port(), true, error, true));
        run_async_case(io, router, [&]() -> asio::awaitable<void> {
            bool secure = secure_first;
            for (const auto* name : {"first.example.com", "second.example.com", "third.example.com"}) {
                auto reply = co_await router.handle_dns_request(veladns::build_query_packet(1, name, veladns::dns_type_a), secure, true);
                veladns::response_info info;
                ASSERT_TRUE(veladns::inspect_response(reply, veladns::dns_type_a, info));
                ASSERT_TRUE(info.has_wanted_answer_);
                ASSERT_TRUE(info.min_ttl_ > 0 && info.min_ttl_ <= 600);
                secure = !secure;
            }
        });
    }
}

VELADNS_TEST(dns_router_offline_cn_overseas_fallback_and_singleflight) {
    mock_udp_dns mock_rec({
        {"cn.example.com", {{{{223, 5, 5, 5}}}, {}, 120}},
        {"global.example.com", {{{{93, 184, 216, 34}}}, {}, 120}},
        {"fallback.example.com", {{{{93, 184, 216, 34}}}, {}, 300}},
    });
    mock_udp_dns mock_sec({
        {"global.example.com", {{{{93, 184, 216, 34}}}, {}, 120}},
        {"fallback.example.com", {{{{93, 184, 216, 34}}}, {}, 300}},
        {"sf.example.com", {{{{1, 1, 1, 1}}}, {}, 120, std::chrono::milliseconds(80)}},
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

    veladns::cidr_set cn_cidrs;
    std::string err;
    ASSERT_TRUE(cn_cidrs.load_text("223.5.5.0/24\n", err));
    const auto priv_domains = veladns::build_private_domains_matcher();
    veladns::domain_matcher bundled_direct;
    veladns::domain_matcher bundled_proxy;
    auto init_rules = std::make_shared<veladns::rule_snapshot>();
    init_rules->hosts_ = std::make_shared<veladns::hosts_matcher>();
    init_rules->direct_domains_ = std::make_shared<veladns::domain_matcher>();
    init_rules->realip_domains_ = std::make_shared<veladns::domain_matcher>();
    init_rules->user_proxy_domains_ = std::make_shared<veladns::domain_matcher>();

    veladns::logger log(veladns::log_level::error);
    veladns::metrics_registry metrics;
    asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);

    veladns::dns_router router(io, cfg, {cn_cidrs, priv_domains, bundled_direct, bundled_proxy}, init_rules, metrics, log, false);
    ASSERT_TRUE(router.init_with_upstreams(mock_sec.port(), mock_rec.port(), false, err));

    std::vector<std::uint8_t> cn_reply;
    std::vector<std::uint8_t> global_reply;
    std::vector<std::uint8_t> fallback_reply;
    concurrent_replies sf_replies{};

    run_async_case(io, router, [&]() -> asio::awaitable<void> {
        cn_reply = co_await router.handle_dns_request(
            veladns::build_query_packet(0x0101, "cn.example.com", veladns::dns_type_a), false, true);
        ASSERT_EQ(mock_sec.total_queries(), 0);
        ASSERT_EQ(mock_mihomo.accept_count(), 0);

        global_reply = co_await router.handle_dns_request(
            veladns::build_query_packet(0x0102, "global.example.com", veladns::dns_type_a), false, true);

        mock_mihomo.stop();
        fallback_reply = co_await router.handle_dns_request(
            veladns::build_query_packet(0x0103, "fallback.example.com", veladns::dns_type_a), false, true);

        sf_replies = co_await concurrent_lookups(router, "sf.example.com", 0x0200, true);
    });

    {
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(cn_reply, veladns::dns_type_a, info));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
        ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
        ASSERT_EQ(info.ipv4_answers_[0], ((223u << 24) | (5u << 16) | (5u << 8) | 5u));
    }
    {
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(global_reply, veladns::dns_type_a, info));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
        ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
        ASSERT_EQ(info.ipv4_answers_[0], ((198u << 24) | (18u << 16) | 42u));
    }
    {
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(fallback_reply, veladns::dns_type_a, info));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
        ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
        ASSERT_EQ(info.ipv4_answers_[0], ((93u << 24) | (184u << 16) | (216u << 8) | 34u));
        ASSERT_TRUE(info.has_ttl_);
        ASSERT_EQ(info.min_ttl_, 5u);
    }

    ASSERT_EQ(mock_sec.count_for("sf.example.com"), 1);
    for (std::size_t i = 0; i < sf_replies.size(); ++i) {
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(sf_replies[i], veladns::dns_type_a, info));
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

VELADNS_TEST(dns_router_hosts_private_ptr_three_tier_and_cn_fallback) {
    mock_udp_dns mock_rec({
        {"cdn.apple.example.com", {{{{223, 5, 5, 10}}}, {}, 120}},
        {"baidu.example.com", {{{{220, 181, 38, 148}}}, {}, 120}},
        {"broken-cn.example.com", {{}, {}, 60, std::chrono::milliseconds(0), true}},
    });
    mock_udp_dns mock_sec({
        {"ncsi.example.com", {{{{20, 40, 60, 80}}}, {}, 120}},
        {"broken-cn.example.com", {{{{223, 5, 5, 99}}}, {}, 120}},
        {"cdn.apple.example.com", {{{{17, 1, 2, 3}}}, {}, 120}},
    });
    mock_mihomo_tcp mock_mihomo;

    veladns::cidr_set cn_cidrs;
    std::string err;
    ASSERT_TRUE(cn_cidrs.load_text("223.5.5.0/24\n220.181.38.0/24\n", err));
    const auto priv_domains = veladns::build_private_domains_matcher();

    veladns::domain_matcher bundled_direct;
    ASSERT_TRUE(bundled_direct.add_rule("domain:baidu.example.com", err));
    ASSERT_TRUE(bundled_direct.add_rule("domain:override-proxy.example.com", err));
    bundled_direct.finalize();

    veladns::domain_matcher bundled_proxy;
    ASSERT_TRUE(bundled_proxy.add_rule("domain:apple.example.com", err));
    bundled_proxy.finalize();

    auto hosts = std::make_shared<veladns::hosts_matcher>();
    veladns::hosts_stats hstats{};
    std::string canonical;
    hosts->load_text("192.168.1.50 nas.lan\n", hstats, canonical);

    auto user_direct = std::make_shared<veladns::domain_matcher>();
    ASSERT_TRUE(user_direct->add_rule("domain:cdn.apple.example.com", err));
    ASSERT_TRUE(user_direct->add_rule("domain:broken-cn.example.com", err));
    user_direct->finalize();

    auto user_realip = std::make_shared<veladns::domain_matcher>();
    ASSERT_TRUE(user_realip->add_rule("full:ncsi.example.com", err));
    user_realip->finalize();

    auto user_proxy = std::make_shared<veladns::domain_matcher>();
    ASSERT_TRUE(user_proxy->add_rule("full:override-proxy.example.com", err));
    user_proxy->finalize();

    auto rules = std::make_shared<veladns::rule_snapshot>();
    rules->hosts_ = hosts;
    rules->direct_domains_ = user_direct;
    rules->realip_domains_ = user_realip;
    rules->user_proxy_domains_ = user_proxy;

    // 1. Test with CN_FALLBACK=yes.
    {
        veladns::config cfg;
        cfg.auto_enabled_ = true;
        cfg.auto_host_ = "127.0.0.1";
        cfg.auto_port_ = mock_mihomo.port();
        cfg.cn_fallback_ = true;
        cfg.level_ = veladns::log_level::error;

        veladns::logger log(veladns::log_level::error);
        veladns::metrics_registry metrics;
        asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);
        veladns::dns_router router(io, cfg, {cn_cidrs, priv_domains, bundled_direct, bundled_proxy}, rules, metrics, log, false);
        ASSERT_TRUE(router.init_with_upstreams(mock_sec.port(), mock_rec.port(), false, err));

        run_async_case(io, router, [&]() -> asio::awaitable<void> {
            // Hosts A + NODATA AAAA + reverse PTR (0 upstream queries).
            {
                auto rep = co_await router.handle_dns_request(veladns::build_query_packet(1, "nas.lan", veladns::dns_type_a), false, true);
                veladns::response_info info;
                ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_a, info));
                ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
                ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
                ASSERT_EQ(info.ipv4_answers_[0], ((192u << 24) | (168u << 16) | (1u << 8) | 50u));

                auto rep6 = co_await router.handle_dns_request(veladns::build_query_packet(2, "nas.lan", veladns::dns_type_aaaa), false, true);
                ASSERT_TRUE(veladns::inspect_response(rep6, veladns::dns_type_aaaa, info));
                ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
                ASSERT_EQ(info.ancount_, static_cast<std::uint16_t>(0));

                auto ptr = co_await router.handle_dns_request(veladns::build_query_packet(3, "50.1.168.192.in-addr.arpa", veladns::dns_type_ptr), false, true);
                ASSERT_TRUE(veladns::inspect_response(ptr, veladns::dns_type_ptr, info));
                ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
                ASSERT_EQ(info.ancount_, static_cast<std::uint16_t>(1));

                auto chaos = co_await router.handle_dns_request(veladns::build_query_packet(4, "nas.lan", veladns::dns_type_a, 3), false, true);
                ASSERT_TRUE(veladns::inspect_response(chaos, veladns::dns_type_a, info));
                ASSERT_EQ(info.rcode_, veladns::dns_rcode_nxdomain);
                ASSERT_EQ(info.ancount_, 0);
            }

            // Private domains & Fake-IP PTRs blocked on both :53 and :5304 with 0 upstream queries.
            for (bool sec_listener : {false, true}) {
                for (const char* name : {"other.lan", "42.0.18.198.in-addr.arpa", "2.4.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.6.7.8.9.a.b.c.d.e.f.d.f.ip6.arpa"}) {
                    const std::uint16_t qt = (std::string(name).find("arpa") != std::string::npos) ? veladns::dns_type_ptr : veladns::dns_type_a;
                    auto rep = co_await router.handle_dns_request(veladns::build_query_packet(4, name, qt), sec_listener, true);
                    veladns::response_info info;
                    ASSERT_TRUE(veladns::inspect_response(rep, qt, info));
                    ASSERT_EQ(info.rcode_, veladns::dns_rcode_nxdomain);
                }
            }
            ASSERT_EQ(mock_rec.total_queries(), 0);
            ASSERT_EQ(mock_sec.total_queries(), 0);

            // realip.txt -> encrypted real IP bypassing Mihomo.
            {
                auto rep = co_await router.handle_dns_request(veladns::build_query_packet(5, "ncsi.example.com", veladns::dns_type_a), false, true);
                veladns::response_info info;
                ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_a, info));
                ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
                ASSERT_EQ(info.ipv4_answers_[0], ((20u << 24) | (40u << 16) | (60u << 8) | 80u));
                ASSERT_EQ(mock_mihomo.query_count(), 0);
            }

            // User direct.txt overrides bundled proxy.txt and hits domestic recursive only.
            {
                auto rep = co_await router.handle_dns_request(veladns::build_query_packet(6, "cdn.apple.example.com", veladns::dns_type_a), false, true);
                veladns::response_info info;
                ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_a, info));
                ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
                ASSERT_EQ(info.ipv4_answers_[0], ((223u << 24) | (5u << 16) | (5u << 8) | 10u));
                ASSERT_EQ(mock_sec.count_for("cdn.apple.example.com"), 0);
            }

            // User proxy.txt overrides bundled direct.txt -> Mihomo Fake-IP.
            {
                auto rep = co_await router.handle_dns_request(veladns::build_query_packet(7, "override-proxy.example.com", veladns::dns_type_a), false, true);
                veladns::response_info info;
                ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_a, info));
                ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
                ASSERT_EQ(info.ipv4_answers_[0], ((198u << 24) | (18u << 16) | 42u));
            }

            // Bundled direct.txt -> domestic recursive only.
            {
                auto rep = co_await router.handle_dns_request(veladns::build_query_packet(8, "baidu.example.com", veladns::dns_type_a), false, true);
                veladns::response_info info;
                ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_a, info));
                ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
                ASSERT_EQ(info.ipv4_answers_[0], ((220u << 24) | (181u << 16) | (38u << 8) | 148u));
            }

            // CN_FALLBACK=yes falls back to secure channel on recursive SERVFAIL.
            {
                auto rep = co_await router.handle_dns_request(veladns::build_query_packet(9, "broken-cn.example.com", veladns::dns_type_a), false, true);
                veladns::response_info info;
                ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_a, info));
                ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
                ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
                ASSERT_EQ(info.ipv4_answers_[0], ((223u << 24) | (5u << 16) | (5u << 8) | 99u));
            }
        });

        ASSERT_EQ(metrics.decisions_[static_cast<std::size_t>(veladns::decision_kind::hosts)], 3u);
        ASSERT_EQ(metrics.decisions_[static_cast<std::size_t>(veladns::decision_kind::rejected_private)], 4u);
        ASSERT_EQ(metrics.decisions_[static_cast<std::size_t>(veladns::decision_kind::secure_listener_rejected_private)], 3u);
        ASSERT_EQ(metrics.decisions_[static_cast<std::size_t>(veladns::decision_kind::realip)], 1u);
    }

    // 2. Test CN_FALLBACK=no fails closed with SERVFAIL without touching secure upstream.
    {
        mock_sec.reset_counts();
        veladns::config cfg;
        cfg.cn_fallback_ = false;
        cfg.level_ = veladns::log_level::error;

        veladns::logger log(veladns::log_level::error);
        veladns::metrics_registry metrics;
        asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);
        veladns::dns_router router(io, cfg, {cn_cidrs, priv_domains, bundled_direct, bundled_proxy}, rules, metrics, log, false);
        ASSERT_TRUE(router.init_with_upstreams(mock_sec.port(), mock_rec.port(), false, err));

        std::vector<std::uint8_t> broken_rep;
        run_async_case(io, router, [&]() -> asio::awaitable<void> {
            broken_rep = co_await router.handle_dns_request(veladns::build_query_packet(10, "broken-cn.example.com", veladns::dns_type_a), false, true);
        });

        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(broken_rep, veladns::dns_type_a, info));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_servfail);
        ASSERT_EQ(mock_sec.total_queries(), 0);
    }
}

VELADNS_TEST(dns_router_rule_reload_reclassifies_warm_names) {
    const std::string name = "cdn.warm.example.com";
    mock_udp_dns recursive({{name, {{{{223, 5, 5, 1}}}, {}, 120}}});
    mock_udp_dns secure({{name, {{{{8, 8, 4, 4}}}, {}, 120}}});
    mock_mihomo_tcp mihomo;
    veladns::config cfg;
    cfg.auto_enabled_ = true;
    cfg.auto_host_ = "127.0.0.1";
    cfg.auto_port_ = mihomo.port();
    cfg.ipv6_ = veladns::ipv6_mode::yes_only6;
    std::string err;
    veladns::cidr_set cidrs;
    ASSERT_TRUE(cidrs.load_text("223.5.5.0/24\n", err));
    const auto priv = veladns::build_private_domains_matcher();
    const veladns::domain_matcher empty;
    veladns::logger log(veladns::log_level::error);
    veladns::metrics_registry metrics;
    asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);
    veladns::dns_router router(io, cfg, {cidrs, priv, empty, empty}, nullptr, metrics, log, false);
    ASSERT_TRUE(router.init_with_upstreams(secure.port(), recursive.port(), false, err));

    auto rule = std::make_shared<veladns::domain_matcher>();
    ASSERT_TRUE(rule->add_rule(R"(regexp:(^|\.)warm\.example\.com$)", err));
    rule->finalize();
    auto proxy = std::make_shared<veladns::rule_snapshot>();
    proxy->user_proxy_domains_ = rule;
    auto direct = std::make_shared<veladns::rule_snapshot>(*proxy);
    direct->direct_domains_ = rule;
    auto real = std::make_shared<veladns::rule_snapshot>(*direct);
    real->realip_domains_ = rule;

    run_async_case(io, router, [&]() -> asio::awaitable<void> {
        auto address = [&](bool secure_listener) -> asio::awaitable<std::uint32_t> {
            auto reply = co_await router.handle_dns_request(veladns::build_query_packet(17, name, veladns::dns_type_a), secure_listener, true);
            veladns::response_info info;
            ASSERT_TRUE(veladns::inspect_response(reply, veladns::dns_type_a, info));
            ASSERT_EQ(info.ipv4_answers_.size(), 1u);
            co_return info.ipv4_answers_.front();
        };
        constexpr auto domestic_ip = (223u << 24) | (5u << 16) | (5u << 8) | 1u;
        constexpr auto secure_ip = (8u << 24) | (8u << 16) | (4u << 8) | 4u;
        constexpr auto fake_ip = (198u << 24) | (18u << 16) | 42u;
        ASSERT_EQ(co_await address(false), domestic_ip);
        router.update_rules(proxy);
        ASSERT_EQ(co_await address(false), fake_ip);
        ASSERT_EQ(co_await address(true), secure_ip);
        ASSERT_EQ(co_await address(false), fake_ip);
        auto v6 = co_await router.handle_dns_request(veladns::build_query_packet(18, name, veladns::dns_type_aaaa), false, true);
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(v6, veladns::dns_type_aaaa, info));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
        ASSERT_EQ(info.ancount_, 0u);
        router.update_rules(direct);
        ASSERT_EQ(co_await address(false), domestic_ip);
        router.update_rules(real);
        ASSERT_EQ(co_await address(false), secure_ip);
        router.update_rules(nullptr);
        ASSERT_EQ(co_await address(false), domestic_ip);
        ASSERT_EQ(mihomo.query_count(), 2);
        ASSERT_EQ(metrics.decisions_[static_cast<std::size_t>(veladns::decision_kind::unknown)], 2u);
        ASSERT_EQ(metrics.decisions_[static_cast<std::size_t>(veladns::decision_kind::proxy)], 2u);
    });
}

VELADNS_TEST(dns_router_failed_classification_and_validated_negatives) {
    const mock_udp_dns::record unavailable{{}, {}, 60, std::chrono::milliseconds(0), true};
    mock_udp_dns recursive({
        {"missing.example.com", unavailable},
        {"v6-fallback.example.com", unavailable},
    });
    mock_udp_dns secure({
        {"v6-fallback.example.com", {{}, {{0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}}, 60}},
    });
    mock_mihomo_tcp mihomo;
    veladns::cidr_set cidrs;
    const auto priv = veladns::build_private_domains_matcher();
    const veladns::domain_matcher empty;
    const veladns::logger log(veladns::log_level::error);

    for (bool fallback : {false, true}) {
        veladns::config cfg;
        cfg.cn_fallback_ = fallback;
        cfg.auto_enabled_ = true;
        cfg.auto_host_ = "127.0.0.1";
        cfg.auto_port_ = mihomo.port();
        cfg.auto_forward_check_ = false;
        asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);
        veladns::metrics_registry metrics;
        veladns::dns_router router(io, cfg, {cidrs, priv, empty, empty}, nullptr, metrics, log, false);
        std::string error;
        ASSERT_TRUE(router.init_with_upstreams(secure.port(), recursive.port(), false, error));

        run_async_case(io, router, [&]() -> asio::awaitable<void> {
            auto check_empty = [&](std::string_view name, std::uint16_t type, std::uint8_t expected) -> asio::awaitable<void> {
                auto reply = co_await router.handle_dns_request(veladns::build_query_packet(type, name, type), false, true);
                veladns::response_info info;
                ASSERT_TRUE(veladns::inspect_response(reply, type, info));
                ASSERT_EQ(info.rcode_, expected);
                ASSERT_EQ(info.ancount_, 0);
            };
            using namespace asio::experimental::awaitable_operators;
            const auto missing = fallback ? veladns::dns_rcode_nxdomain : veladns::dns_rcode_servfail;
            co_await (check_empty("missing.example.com", veladns::dns_type_a, missing) &&
                check_empty("missing.example.com", veladns::dns_type_aaaa, missing) &&
                check_empty("v6-fallback.example.com", veladns::dns_type_a, fallback ? veladns::dns_rcode_noerror : veladns::dns_rcode_servfail));
            ASSERT_EQ(mihomo.query_count(), 0);
            if (!fallback) {
                ASSERT_EQ(secure.total_queries(), 0);
                ASSERT_EQ(metrics.decisions_[static_cast<std::size_t>(veladns::decision_kind::classified_overseas)], 0u);
                co_return;
            }

            // A NODATA does not deny the AAAA RRset for an IPv6-only name.
            auto reply = co_await router.handle_dns_request(veladns::build_query_packet(20, "v6-fallback.example.com", veladns::dns_type_aaaa), false, true);
            veladns::response_info info;
            ASSERT_TRUE(veladns::inspect_response(reply, veladns::dns_type_aaaa, info));
            ASSERT_TRUE(info.has_wanted_answer_);
            ASSERT_EQ(mihomo.query_count(), 1);
        });
    }
}

VELADNS_TEST(dns_router_auto_forward_off_check_no_yes_only6_and_shuffle_lite) {
    const std::array<std::uint8_t, 16> v6_real = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    const std::array<std::uint8_t, 16> v6_cn = {0x24, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    mock_udp_dns mock_rec({
        {"cn-v6.example.com", {{{{223, 5, 5, 1}}}, {v6_cn}, 120}},
        {"v6only.example.com", {{}, {v6_real}, 120}},
        {"fast-global.example.com", {{{{93, 184, 216, 34}}}, {}, 120}},
        {"sf-cn.example.com", {{{{223, 5, 5, 2}}}, {}, 120, std::chrono::milliseconds(80)}},
        {"multi.cn.example.com", {{{{223, 5, 5, 10}}, {{223, 5, 5, 11}}}, {}, 120, std::chrono::milliseconds(0), false, true}},
        {"edge.example.com", {{{{223, 5, 5, 10}}, {{223, 5, 5, 11}}}, {}, 120}},
    });
    mock_udp_dns mock_sec({
        {"proxy-real.example.com", {{{{8, 8, 8, 8}}}, {}, 120}},
        {"v6only.example.com", {{}, {v6_real}, 120}},
        {"fast-global.example.com", {{{{93, 184, 216, 34}}}, {}, 300}},
        {"multi.cn.example.com", {{{{223, 5, 5, 10}}, {{223, 5, 5, 11}}}, {}, 120, std::chrono::milliseconds(0), false, true}},
        {"edge.example.com", {{{{223, 5, 5, 10}}, {{223, 5, 5, 11}}}, {}, 120}},
    });

    veladns::cidr_set cn_cidrs;
    std::string err;
    ASSERT_TRUE(cn_cidrs.load_text("223.5.5.0/24\n", err));
    const auto priv_domains = veladns::build_private_domains_matcher();
    veladns::domain_matcher bundled_direct;
    ASSERT_TRUE(bundled_direct.add_rule("full:cn-v6.example.com", err));
    ASSERT_TRUE(bundled_direct.add_rule("full:sf-cn.example.com", err));
    ASSERT_TRUE(bundled_direct.add_rule("full:multi.cn.example.com", err));
    bundled_direct.finalize();

    veladns::domain_matcher bundled_proxy;
    ASSERT_TRUE(bundled_proxy.add_rule("full:proxy-real.example.com", err));
    bundled_proxy.finalize();

    auto rules = std::make_shared<veladns::rule_snapshot>();
    rules->hosts_ = std::make_shared<veladns::hosts_matcher>();
    rules->direct_domains_ = std::make_shared<veladns::domain_matcher>();
    rules->realip_domains_ = std::make_shared<veladns::domain_matcher>();
    rules->user_proxy_domains_ = std::make_shared<veladns::domain_matcher>();

    // A. AUTO_FORWARD=no resolves proxy rules via encrypted DNSSEC channel to real IP (not SERVFAIL).
    {
        veladns::config cfg;
        cfg.auto_enabled_ = false;
        cfg.level_ = veladns::log_level::error;

        veladns::logger log(veladns::log_level::error);
        veladns::metrics_registry metrics;
        asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);
        veladns::dns_router router(io, cfg, {cn_cidrs, priv_domains, bundled_direct, bundled_proxy}, rules, metrics, log, false);
        ASSERT_TRUE(router.init_with_upstreams(mock_sec.port(), mock_rec.port(), false, err));

        std::vector<std::uint8_t> rep;
        run_async_case(io, router, [&]() -> asio::awaitable<void> {
            rep = co_await router.handle_dns_request(veladns::build_query_packet(21, "proxy-real.example.com", veladns::dns_type_a), false, true);
        });

        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_a, info));
        ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
        ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
        ASSERT_EQ(info.ipv4_answers_[0], ((8u << 24) | (8u << 16) | (8u << 8) | 8u));
        ASSERT_EQ(metrics.decisions_[static_cast<std::size_t>(veladns::decision_kind::secure_non_cn)], 1u);
    }

    // B. IPV6=yes_only6 (default), AUTO_FORWARD_CHECK=no, domestic Singleflight, and SHUFFLE=lite.
    {
        mock_rec.reset_counts();
        mock_sec.reset_counts();
        mock_mihomo_tcp mock_mihomo;

        veladns::config cfg;
        cfg.auto_enabled_ = true;
        cfg.auto_host_ = "127.0.0.1";
        cfg.auto_port_ = mock_mihomo.port();
        cfg.auto_forward_check_ = false;
        cfg.ipv6_ = veladns::ipv6_mode::yes_only6;
        cfg.shuffle_ = veladns::shuffle_mode::lite;
        cfg.level_ = veladns::log_level::error;

        veladns::logger log(veladns::log_level::error);
        veladns::metrics_registry metrics;
        asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);
        veladns::dns_router router(io, cfg, {cn_cidrs, priv_domains, bundled_direct, bundled_proxy}, rules, metrics, log, false);
        ASSERT_TRUE(router.init_with_upstreams(mock_sec.port(), mock_rec.port(), false, err));

        run_async_case(io, router, [&]() -> asio::awaitable<void> {
            // 1) Proxy AAAA under yes_only6 -> empty NOERROR with ZERO upstream queries (no probe leak).
            {
                auto rep6 = co_await router.handle_dns_request(veladns::build_query_packet(30, "proxy-real.example.com", veladns::dns_type_aaaa), false, true);
                veladns::response_info info;
                ASSERT_TRUE(veladns::inspect_response(rep6, veladns::dns_type_aaaa, info));
                ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
                ASSERT_EQ(info.ancount_, static_cast<std::uint16_t>(0));
                ASSERT_EQ(mock_sec.count_for("proxy-real.example.com"), 0);
                ASSERT_EQ(mock_mihomo.query_count(), 0);
            }

            // 2) Domestic AAAA under yes_only6 -> returns domestic IPv6.
            {
                auto rep6 = co_await router.handle_dns_request(veladns::build_query_packet(31, "cn-v6.example.com", veladns::dns_type_aaaa), false, true);
                veladns::response_info info;
                ASSERT_TRUE(veladns::inspect_response(rep6, veladns::dns_type_aaaa, info));
                ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
                ASSERT_EQ(info.ancount_, static_cast<std::uint16_t>(1));
                ASSERT_TRUE(info.has_wanted_answer_);
            }

            // 3) Unknown IPv6-only overseas domain -> allowed and gets Fake-IPv6.
            {
                auto rep6 = co_await router.handle_dns_request(veladns::build_query_packet(32, "v6only.example.com", veladns::dns_type_aaaa), false, true);
                veladns::response_info info;
                ASSERT_TRUE(veladns::inspect_response(rep6, veladns::dns_type_aaaa, info));
                ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
                ASSERT_EQ(info.ancount_, static_cast<std::uint16_t>(1));
                ASSERT_TRUE(info.has_wanted_answer_);
            }

            // 4) AUTO_FORWARD_CHECK=no -> forwards overseas A straight to Mihomo (0 queries to mock_sec),
            // and falls back to mock_sec (5s TTL) once Mihomo is stopped.
            {
                const int sec_before = mock_sec.total_queries();
                auto rep = co_await router.handle_dns_request(veladns::build_query_packet(33, "fast-global.example.com", veladns::dns_type_a), false, true);
                veladns::response_info info;
                ASSERT_TRUE(veladns::inspect_response(rep, veladns::dns_type_a, info));
                ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
                ASSERT_EQ(info.ipv4_answers_[0], ((198u << 24) | (18u << 16) | 42u));
                ASSERT_EQ(mock_sec.total_queries(), sec_before);

                mock_mihomo.stop();
                auto fb = co_await router.handle_dns_request(veladns::build_query_packet(34, "fast-global.example.com", veladns::dns_type_a), false, true);
                ASSERT_TRUE(veladns::inspect_response(fb, veladns::dns_type_a, info));
                ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
                ASSERT_EQ(info.ipv4_answers_[0], ((93u << 24) | (184u << 16) | (216u << 8) | 34u));
                ASSERT_EQ(info.min_ttl_, 5u);
            }

            // 5) Domestic channel Singleflight: 4 concurrent queries -> 1 upstream lookup.
            {
                const auto replies = co_await concurrent_lookups(router, "sf-cn.example.com", 40, false);
                ASSERT_EQ(mock_rec.count_for("sf-cn.example.com"), 1);
                for (std::size_t i = 0; i < replies.size(); ++i) {
                    veladns::response_info info;
                    ASSERT_TRUE(veladns::inspect_response(replies[i], veladns::dns_type_a, info));
                    ASSERT_EQ(info.id_, static_cast<std::uint16_t>(40 + i));
                    ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
                    ASSERT_EQ(info.ipv4_answers_[0], ((223u << 24) | (5u << 16) | (5u << 8) | 2u));
                }
            }

            // 6) SHUFFLE=lite flattens CNAME + strips Authority on :53, while :5304 retains CNAME.
            {
                auto rep53 = co_await router.handle_dns_request(veladns::build_query_packet(50, "multi.cn.example.com", veladns::dns_type_a), false, true);
                veladns::response_info info53;
                ASSERT_TRUE(veladns::inspect_response(rep53, veladns::dns_type_a, info53));
                ASSERT_EQ(info53.ancount_, static_cast<std::uint16_t>(2));
                ASSERT_EQ(info53.nscount_, static_cast<std::uint16_t>(0));
                const std::set<std::uint32_t> ips(info53.ipv4_answers_.begin(), info53.ipv4_answers_.end());
                ASSERT_TRUE(ips.contains((223u << 24) | (5u << 16) | (5u << 8) | 10u));
                ASSERT_TRUE(ips.contains((223u << 24) | (5u << 16) | (5u << 8) | 11u));

                auto rep5304 = co_await router.handle_dns_request(veladns::build_query_packet(51, "multi.cn.example.com", veladns::dns_type_a), true, true);
                veladns::response_info info5304;
                ASSERT_TRUE(veladns::inspect_response(rep5304, veladns::dns_type_a, info5304));
                ASSERT_EQ(info5304.ancount_, static_cast<std::uint16_t>(3));
            }
        });
    }
}
