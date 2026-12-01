#pragma once

#include <pthread.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <memory>
#include <mutex>
#include <span>
#include <string>
#include <thread>
#include <unordered_set>
#include <vector>

#include <asio.hpp>

#include "cidr_set.hpp"
#include "circuit_breaker.hpp"
#include "config.hpp"
#include "dns_wire.hpp"
#include "doh_bridge.hpp"
#include "domain_rules.hpp"
#include "logger.hpp"
#include "lru_cache.hpp"
#include "metrics.hpp"
#include "rule_publisher.hpp"
#include "tcp_dns_client.hpp"
#include "unbound_client.hpp"

namespace veladns {

// Strictly homogeneous Share-Nothing worker:
// Every worker owns one thread + one single-owner Asio io_context, binds ALL service ports
// (:53 UDP/TCP, :5304 UDP/TCP, :5308 HTTP) via SO_REUSEPORT, owns private LRU cache, private
// circuit breaker, private loopback DoH bridge + libcurl multi, private validating & recursive
// libunbound contexts, and adopts immutable rule snapshots from its lock-free rule_mailbox.
class dns_worker final {
public:
    dns_worker(
        const config& cfg,
        std::shared_ptr<const cidr_set> cn_cidrs,
        std::shared_ptr<const domain_matcher> private_domains,
        std::shared_ptr<const rule_snapshot> initial_rules,
        rule_mailbox& mailbox,
        worker_metrics& own_metrics,
        const metrics_registry& all_metrics,
        const logger& log,
        bool enable_startup_probes = true);

    ~dns_worker();

    dns_worker(const dns_worker&) = delete;
    dns_worker& operator=(const dns_worker&) = delete;

    // Phase 1: launch thread, bind all sockets, initialize private DoH bridge & libunbound contexts.
    void start();
    [[nodiscard]] bool wait_until_ready();

    // Phase 2: open admission (start UDP/TCP/HTTP loops & startup probes) after full-group ready barrier.
    void request_serve();
    [[nodiscard]] bool wait_until_serving();

    // Direct-disconnect shutdown: close listeners, disconnect active TCP clients, cancel upstream I/O,
    // and release work guard so all coroutines unwind and drain cleanly before thread exit.
    void request_stop() noexcept;
    void join();

    [[nodiscard]] bool is_current_thread() const noexcept;
    [[nodiscard]] std::exception_ptr failure() const noexcept;

    [[nodiscard]] std::uint16_t bound_main_port() const noexcept {
        return bound_main_port_.load(std::memory_order_acquire);
    }
    [[nodiscard]] std::uint16_t bound_secure_port() const noexcept {
        return bound_secure_port_.load(std::memory_order_acquire);
    }
    [[nodiscard]] std::uint16_t bound_metrics_port() const noexcept {
        return bound_metrics_port_.load(std::memory_order_acquire);
    }

private:
    struct resolve_outcome final {
        bool ok_{false};
        bool bogus_{false};
        bool timed_out_{false};
        bool canceled_{false};
        std::uint8_t rcode_{dns_rcode_servfail};
        response_info info_{};
        std::vector<std::uint8_t> packet_{};
    };

    struct auto_forward_outcome final {
        bool ok_{false};
        bool canceled_{false};
        response_info info_{};
        std::vector<std::uint8_t> packet_{};
    };

    void run_thread();
    void prepare_on_owner();
    void serve_on_owner();
    void stop_on_owner() noexcept;
    void record_failure(std::exception_ptr failure) noexcept;

    void adopt_rules_if_published() noexcept;
    [[nodiscard]] bool bind_udp_reuseport(asio::ip::udp::socket& sock, const asio::ip::address& addr, std::uint16_t port, std::string& error);
    [[nodiscard]] bool bind_tcp_reuseport(asio::ip::tcp::acceptor& acc, const asio::ip::address& addr, std::uint16_t port, std::string& error);

    asio::awaitable<void> udp_loop(asio::ip::udp::socket& sock, bool secure_listener);
    asio::awaitable<void> tcp_accept_loop(asio::ip::tcp::acceptor& acc, bool secure_listener);
    asio::awaitable<void> handle_tcp_dns_client(std::shared_ptr<asio::ip::tcp::socket> sock, bool secure_listener);
    asio::awaitable<void> admin_accept_loop();
    asio::awaitable<void> handle_admin_http_client(std::shared_ptr<asio::ip::tcp::socket> sock);

    [[nodiscard]] asio::awaitable<std::vector<std::uint8_t>> handle_dns_request(std::vector<std::uint8_t> req, bool secure_listener, bool is_udp);
    [[nodiscard]] asio::awaitable<std::vector<std::uint8_t>> route_main_query(const parsed_query& q, std::span<const std::uint8_t> raw_req);
    [[nodiscard]] asio::awaitable<std::vector<std::uint8_t>> route_secure_query(const parsed_query& q, std::span<const std::uint8_t> raw_req);

    [[nodiscard]] asio::awaitable<resolve_outcome> resolve_unbound(unbound_client& client, const parsed_query& q, std::span<const std::uint8_t> raw_req, std::chrono::milliseconds timeout, bool is_secure);
    [[nodiscard]] asio::awaitable<resolve_outcome> resolve_secure_cached(const parsed_query& q, std::span<const std::uint8_t> raw_req);
    [[nodiscard]] asio::awaitable<auto_forward_outcome> exchange_auto_forward(const parsed_query& q, std::span<const std::uint8_t> raw_req, std::chrono::milliseconds budget);

    config cfg_;
    std::shared_ptr<const cidr_set> cn_cidrs_;
    std::shared_ptr<const domain_matcher> private_domains_;
    std::shared_ptr<const rule_snapshot> current_rules_;
    rule_mailbox& mailbox_;
    worker_metrics& own_metrics_;
    const metrics_registry& all_metrics_;
    const logger& log_;
    bool enable_startup_probes_{true};

    // Single-owner Asio io_context: reactor operations run lock-free on the worker thread.
    asio::io_context io_;
    std::unique_ptr<asio::executor_work_guard<asio::io_context::executor_type>> work_guard_{};

    asio::ip::udp::socket main_udp_;
    asio::ip::tcp::acceptor main_tcp_;
    asio::ip::udp::socket secure_udp_;
    asio::ip::tcp::acceptor secure_tcp_;
    asio::ip::tcp::acceptor admin_tcp_;
    std::unordered_set<std::shared_ptr<asio::ip::tcp::socket>> active_tcp_sockets_{};

    std::unique_ptr<doh_bridge> doh_bridge_{};
    std::unique_ptr<unbound_client> secure_unbound_{};
    std::unique_ptr<unbound_client> recursive_unbound_{};
    std::unique_ptr<tcp_dns_client> auto_forward_client_{};
    std::unique_ptr<circuit_breaker> auto_forward_circuit_{};
    dns_lru_cache secure_cache_;

    std::atomic<std::uint16_t> bound_main_port_{0};
    std::atomic<std::uint16_t> bound_secure_port_{0};
    std::atomic<std::uint16_t> bound_metrics_port_{0};

    mutable std::mutex mutex_{};
    std::condition_variable cv_{};
    bool started_{false};
    bool ready_{false};
    bool serving_{false};
    bool stop_requested_{false};
    bool owner_stopping_{false};
    std::exception_ptr failure_{};
    pthread_t thread_{};
    bool thread_joinable_{false};
    std::atomic<std::thread::id> thread_id_{};
};

// Coordinates N homogeneous dns_worker instances through two-phase start() -> serve()
// and direct-disconnect request_stop() -> join().
class worker_group final {
public:
    worker_group() = default;
    ~worker_group();

    worker_group(const worker_group&) = delete;
    worker_group& operator=(const worker_group&) = delete;

    void add(dns_worker& member);
    [[nodiscard]] bool start();
    [[nodiscard]] bool serve();
    void request_stop() noexcept;
    void join();

    [[nodiscard]] std::size_t size() const noexcept {
        return members_.size();
    }

private:
    std::vector<dns_worker*> members_{};
    bool started_{false};
    bool serving_{false};
    bool joined_{false};
};

}  // namespace veladns
