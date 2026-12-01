#include "worker.hpp"

#include <sys/socket.h>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <system_error>
#include <utility>

#include "http_admin.hpp"

namespace veladns {

namespace {

constexpr auto tcp_dns_idle_timeout = std::chrono::seconds(10);
constexpr auto admin_http_timeout = std::chrono::seconds(5);
constexpr auto recursive_fallback_timeout = std::chrono::milliseconds(2000);
constexpr auto secure_resolve_timeout = std::chrono::milliseconds(5000);
constexpr auto auto_forward_attempt_timeout = std::chrono::milliseconds(800);
constexpr auto auto_forward_budget = std::chrono::milliseconds(2000);
constexpr std::uint32_t fallback_real_ip_ttl = 5;
constexpr std::uint32_t max_shard_cache_ttl = 86400;

bool is_expected_client_disconnect(const std::error_code& ec) noexcept {
    return ec == asio::error::eof ||
        ec == asio::error::operation_aborted ||
        ec == asio::error::connection_reset ||
        ec == asio::error::broken_pipe ||
        ec == asio::error::connection_aborted;
}

class in_flight_guard final {
public:
    explicit in_flight_guard(listener_counters& counters) noexcept :
        counters_(counters),
        started_(std::chrono::steady_clock::now()) {
        counters_.query_total_.fetch_add(1, std::memory_order_relaxed);
        counters_.in_flight_.fetch_add(1, std::memory_order_relaxed);
    }

    ~in_flight_guard() {
        counters_.in_flight_.fetch_sub(1, std::memory_order_relaxed);
        if (record_latency_) {
            const auto elapsed_us = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - started_).count();
            counters_.observe_latency_ms(static_cast<double>(elapsed_us) / 1000.0);
        }
    }

    void suppress_latency() noexcept {
        record_latency_ = false;
    }

private:
    listener_counters& counters_;
    std::chrono::steady_clock::time_point started_;
    bool record_latency_{true};
};

}  // namespace

dns_worker::dns_worker(
    const config& cfg,
    std::shared_ptr<const cidr_set> cn_cidrs,
    std::shared_ptr<const domain_matcher> private_domains,
    std::shared_ptr<const rule_snapshot> initial_rules,
    rule_mailbox& mailbox,
    worker_metrics& own_metrics,
    const metrics_registry& all_metrics,
    const logger& log,
    bool enable_startup_probes) :
    cfg_(cfg),
    cn_cidrs_(std::move(cn_cidrs)),
    private_domains_(std::move(private_domains)),
    current_rules_(std::move(initial_rules)),
    mailbox_(mailbox),
    own_metrics_(own_metrics),
    all_metrics_(all_metrics),
    log_(log),
    enable_startup_probes_(enable_startup_probes),
    io_(ASIO_CONCURRENCY_HINT_UNSAFE_IO),
    main_udp_(io_),
    main_tcp_(io_),
    secure_udp_(io_),
    secure_tcp_(io_),
    admin_tcp_(io_),
    secure_cache_(std::max<std::size_t>(1024, 8192 / static_cast<std::size_t>(std::max(1, cfg.workers_)))) {}

dns_worker::~dns_worker() {
    request_stop();
    if (thread_joinable_ && !is_current_thread()) {
        (void)::pthread_join(thread_, nullptr);
        thread_joinable_ = false;
    }
}

bool dns_worker::is_current_thread() const noexcept {
    const auto tid = thread_id_.load(std::memory_order_acquire);
    return tid != std::thread::id{} && tid == std::this_thread::get_id();
}

std::exception_ptr dns_worker::failure() const noexcept {
    const std::lock_guard lock(mutex_);
    return failure_;
}

void dns_worker::record_failure(std::exception_ptr failure) noexcept {
    const std::lock_guard lock(mutex_);
    if (!failure_) {
        failure_ = std::move(failure);
    }
    stop_requested_ = true;
    cv_.notify_all();
}

void dns_worker::start() {
    {
        const std::lock_guard lock(mutex_);
        if (started_) {
            throw std::logic_error("dns_worker can only be started once");
        }
        started_ = true;
    }
    work_guard_ = std::make_unique<asio::executor_work_guard<asio::io_context::executor_type>>(asio::make_work_guard(io_));

    // Explicit 4 MiB stack avoids musl libc's 128 KiB default stack overflowing during
    // OpenSSL TLS 1.3 handshake + X.509 verification (demand-paged virtual memory).
    constexpr std::size_t worker_stack_bytes = 4 * 1024 * 1024;
    pthread_attr_t attr{};
    int rc = ::pthread_attr_init(&attr);
    if (rc != 0) {
        throw std::system_error(rc, std::generic_category(), "pthread_attr_init");
    }
    rc = ::pthread_attr_setstacksize(&attr, worker_stack_bytes);
    if (rc == 0) {
        rc = ::pthread_create(
            &thread_,
            &attr,
            [](void* raw) -> void* {
            static_cast<dns_worker*>(raw)->run_thread();
            return nullptr;
        },
            this);
    }
    (void)::pthread_attr_destroy(&attr);
    if (rc != 0) {
        work_guard_.reset();
        throw std::system_error(rc, std::generic_category(), "pthread_create");
    }
    thread_joinable_ = true;
}

bool dns_worker::wait_until_ready() {
    if (is_current_thread()) {
        throw std::logic_error("cannot wait_until_ready on worker's own thread");
    }
    std::unique_lock lock(mutex_);
    cv_.wait(lock, [this]() {
        return ready_ || stop_requested_ || failure_ != nullptr;
    });
    if (failure_ != nullptr) {
        std::rethrow_exception(failure_);
    }
    return ready_ && !stop_requested_;
}

void dns_worker::request_serve() {
    {
        const std::lock_guard lock(mutex_);
        if (stop_requested_ || failure_ != nullptr) {
            return;
        }
        if (!ready_) {
            throw std::logic_error("dns_worker must be ready before serve");
        }
    }
    asio::post(io_, [this]() {
        serve_on_owner();
    });
}

bool dns_worker::wait_until_serving() {
    if (is_current_thread()) {
        throw std::logic_error("cannot wait_until_serving on worker's own thread");
    }
    std::unique_lock lock(mutex_);
    cv_.wait(lock, [this]() {
        return serving_ || stop_requested_ || failure_ != nullptr;
    });
    if (failure_ != nullptr) {
        std::rethrow_exception(failure_);
    }
    return serving_ && !stop_requested_;
}

void dns_worker::request_stop() noexcept {
    bool should_post = false;
    {
        const std::lock_guard lock(mutex_);
        if (!stop_requested_) {
            stop_requested_ = true;
            should_post = started_;
        }
        cv_.notify_all();
    }
    if (should_post) {
        asio::post(io_, [this]() {
            stop_on_owner();
        });
    }
}

void dns_worker::join() {
    if (is_current_thread()) {
        throw std::logic_error("cannot join a dns_worker from its own thread");
    }
    request_stop();
    if (thread_joinable_) {
        (void)::pthread_join(thread_, nullptr);
        thread_joinable_ = false;
    }
}

bool dns_worker::bind_udp_reuseport(asio::ip::udp::socket& sock, const asio::ip::address& addr, std::uint16_t port, std::string& error) {
    std::error_code ec;
    const auto proto = addr.is_v6() ? asio::ip::udp::v6() : asio::ip::udp::v4();
    sock.open(proto, ec);
    if (ec) {
        error = "udp open: " + ec.message();
        return false;
    }
    sock.set_option(asio::socket_base::reuse_address(true), ec);
    int one = 1;
    if (::setsockopt(sock.native_handle(), SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) != 0) {
        error = std::string("udp setsockopt(SO_REUSEPORT): ") + std::strerror(errno);
        return false;
    }
    sock.bind(asio::ip::udp::endpoint(addr, port), ec);
    if (ec) {
        error = "udp bind(" + addr.to_string() + ":" + std::to_string(port) + "): " + ec.message();
        return false;
    }
    return true;
}

bool dns_worker::bind_tcp_reuseport(asio::ip::tcp::acceptor& acc, const asio::ip::address& addr, std::uint16_t port, std::string& error) {
    std::error_code ec;
    const auto proto = addr.is_v6() ? asio::ip::tcp::v6() : asio::ip::tcp::v4();
    acc.open(proto, ec);
    if (ec) {
        error = "tcp open: " + ec.message();
        return false;
    }
    acc.set_option(asio::socket_base::reuse_address(true), ec);
    int one = 1;
    if (::setsockopt(acc.native_handle(), SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) != 0) {
        error = std::string("tcp setsockopt(SO_REUSEPORT): ") + std::strerror(errno);
        return false;
    }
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

void dns_worker::prepare_on_owner() {
    std::error_code addr_ec;
    const auto listen_ip = asio::ip::make_address(cfg_.listen_addr_, addr_ec);
    if (addr_ec) {
        throw std::invalid_argument("invalid listen address " + cfg_.listen_addr_ + ": " + addr_ec.message());
    }

    std::string err;
    if (!bind_tcp_reuseport(main_tcp_, listen_ip, cfg_.main_port_, err)) {
        throw std::runtime_error("main " + err);
    }
    const std::uint16_t main_port = main_tcp_.local_endpoint().port();
    if (!bind_udp_reuseport(main_udp_, listen_ip, main_port, err)) {
        throw std::runtime_error("main " + err);
    }
    bound_main_port_.store(main_port, std::memory_order_release);

    if (!bind_tcp_reuseport(secure_tcp_, listen_ip, cfg_.secure_port_, err)) {
        throw std::runtime_error("secure " + err);
    }
    const std::uint16_t secure_port = secure_tcp_.local_endpoint().port();
    if (!bind_udp_reuseport(secure_udp_, listen_ip, secure_port, err)) {
        throw std::runtime_error("secure " + err);
    }
    bound_secure_port_.store(secure_port, std::memory_order_release);

    if (!bind_tcp_reuseport(admin_tcp_, listen_ip, cfg_.metrics_port_, err)) {
        throw std::runtime_error("admin " + err);
    }
    bound_metrics_port_.store(admin_tcp_.local_endpoint().port(), std::memory_order_release);

    if (cfg_.auto_enabled_) {
        auto_forward_client_ = std::make_unique<tcp_dns_client>(io_, cfg_.auto_host_, cfg_.auto_port_);
        circuit_breaker::options copts;
        copts.name_ = "auto_forward";
        circuit_breaker::hooks chooks;
        chooks.on_state_ = [this](int st) {
            own_metrics_.circuit_state_.store(st, std::memory_order_relaxed);
        };
        chooks.on_backoff_ = [this](double sec) {
            own_metrics_.circuit_backoff_ms_.store(static_cast<std::int64_t>(sec * 1000.0), std::memory_order_relaxed);
        };
        chooks.on_failure_ = [this]() {
            own_metrics_.circuit_failures_.fetch_add(1, std::memory_order_relaxed);
        };
        chooks.on_bypass_ = [this]() {
            own_metrics_.circuit_bypass_.fetch_add(1, std::memory_order_relaxed);
        };
        auto_forward_circuit_ = std::make_unique<circuit_breaker>(std::move(copts), log_, std::move(chooks));
    }

    doh_bridge_ = std::make_unique<doh_bridge>(io_, cfg_, own_metrics_, log_);
    if (!doh_bridge_->bind(err)) {
        throw std::runtime_error(err);
    }

    const int workers = std::max(1, cfg_.workers_);
    const std::string ta_path = resolve_trust_anchor_path(cfg_);
    if (ta_path.empty()) {
        log_.warn("DNSSEC trust anchor file not found; validator running without root key");
    }

    secure_unbound_ = std::make_unique<unbound_client>(io_, log_);
    unbound_options sec_opts;
    sec_opts.validating_ = true;
    sec_opts.verbosity_ = cfg_.unbound_verbosity_;
    sec_opts.forward_port_ = doh_bridge_->listen_port();
    sec_opts.trust_anchor_file_ = ta_path;
    sec_opts.msg_cache_mb_ = std::max(1, 4 / workers);
    sec_opts.rrset_cache_mb_ = std::max(2, 8 / workers);
    sec_opts.key_cache_mb_ = std::max(1, 2 / workers);
    if (!secure_unbound_->init(sec_opts, err)) {
        throw std::runtime_error("secure unbound init: " + err);
    }
    own_metrics_.unbound_secure_up_.store(true, std::memory_order_relaxed);

    recursive_unbound_ = std::make_unique<unbound_client>(io_, log_);
    unbound_options rec_opts;
    rec_opts.validating_ = false;
    rec_opts.verbosity_ = cfg_.unbound_verbosity_;
    rec_opts.msg_cache_mb_ = std::max(1, 2 / workers);
    rec_opts.rrset_cache_mb_ = std::max(1, 4 / workers);
    rec_opts.key_cache_mb_ = 1;
    if (!recursive_unbound_->init(rec_opts, err)) {
        log_.warn("CN classification recursive unbound init failed; falling back to secure resolver (%s)", err.c_str());
        recursive_unbound_.reset();
        own_metrics_.unbound_recursive_up_.store(false, std::memory_order_relaxed);
    } else {
        own_metrics_.unbound_recursive_up_.store(true, std::memory_order_relaxed);
    }
}

void dns_worker::serve_on_owner() {
    if (owner_stopping_) {
        return;
    }
    if (doh_bridge_) {
        doh_bridge_->serve();
    }
    asio::co_spawn(io_, udp_loop(main_udp_, false), asio::detached);
    asio::co_spawn(io_, tcp_accept_loop(main_tcp_, false), asio::detached);
    asio::co_spawn(io_, udp_loop(secure_udp_, true), asio::detached);
    asio::co_spawn(io_, tcp_accept_loop(secure_tcp_, true), asio::detached);
    asio::co_spawn(io_, admin_accept_loop(), asio::detached);

    if (enable_startup_probes_ && doh_bridge_) {
        asio::co_spawn(io_, doh_bridge_->run_startup_probes(), asio::detached);
    }

    {
        const std::lock_guard lock(mutex_);
        serving_ = true;
    }
    cv_.notify_all();
}

void dns_worker::stop_on_owner() noexcept {
    if (owner_stopping_) {
        return;
    }
    owner_stopping_ = true;

    std::error_code ec;
    main_udp_.close(ec);
    main_tcp_.close(ec);
    secure_udp_.close(ec);
    secure_tcp_.close(ec);
    admin_tcp_.close(ec);

    // Direct disconnect: immediately close every active TCP connection on this worker.
    for (const auto& sock : active_tcp_sockets_) {
        close_tcp_socket(*sock);
    }
    active_tcp_sockets_.clear();

    if (recursive_unbound_) {
        recursive_unbound_->stop();
    }
    if (secure_unbound_) {
        secure_unbound_->stop();
    }
    if (doh_bridge_) {
        doh_bridge_->stop();
    }
    own_metrics_.unbound_secure_up_.store(false, std::memory_order_relaxed);
    own_metrics_.unbound_recursive_up_.store(false, std::memory_order_relaxed);

    work_guard_.reset();
}

void dns_worker::run_thread() {
    thread_id_.store(std::this_thread::get_id(), std::memory_order_release);
    try {
        prepare_on_owner();
        bool already_stopping = false;
        {
            const std::lock_guard lock(mutex_);
            ready_ = true;
            already_stopping = stop_requested_;
        }
        cv_.notify_all();

        if (already_stopping) {
            stop_on_owner();
        }
        io_.run();
    } catch (...) {
        record_failure(std::current_exception());
        stop_on_owner();
        try {
            io_.run();
        } catch (...) {
        }
    }

    // Drain complete: destroy owner-thread resources before exiting the worker thread.
    recursive_unbound_.reset();
    secure_unbound_.reset();
    doh_bridge_.reset();
    auto_forward_client_.reset();
    auto_forward_circuit_.reset();
    secure_cache_.clear();
}

void dns_worker::adopt_rules_if_published() noexcept {
    (void)mailbox_.adopt_into(current_rules_);
}

asio::awaitable<void> dns_worker::udp_loop(asio::ip::udp::socket& sock, bool secure_listener) {
    std::vector<std::uint8_t> buf(4096);
    asio::ip::udp::endpoint remote;
    while (!owner_stopping_) {
        std::error_code ec;
        const std::size_t n = co_await sock.async_receive_from(asio::buffer(buf), remote, asio::redirect_error(asio::use_awaitable, ec));
        if (ec) {
            if (owner_stopping_ || ec == asio::error::operation_aborted) {
                break;
            }
            continue;
        }
        if (n < 12) {
            continue;
        }
        std::vector<std::uint8_t> req(buf.begin(), buf.begin() + static_cast<std::ptrdiff_t>(n));
        const auto client_ep = remote;
        asio::co_spawn(
            io_,
            [this, &sock, secure_listener, req = std::move(req), client_ep]() mutable -> asio::awaitable<void> {
            if (owner_stopping_) {
                co_return;
            }
            auto reply = co_await handle_dns_request(std::move(req), secure_listener, true);
            if (!reply.empty() && !owner_stopping_) {
                std::error_code send_ec;
                co_await sock.async_send_to(asio::buffer(reply), client_ep, asio::redirect_error(asio::use_awaitable, send_ec));
                if (send_ec && !owner_stopping_) {
                    auto& counters = secure_listener ? own_metrics_.secure_listener_ : own_metrics_.main_listener_;
                    if (is_expected_client_disconnect(send_ec)) {
                        counters.canceled_total_.fetch_add(1, std::memory_order_relaxed);
                    } else {
                        counters.err_total_.fetch_add(1, std::memory_order_relaxed);
                    }
                }
            }
            co_return;
        },
            asio::detached);
    }
    co_return;
}

asio::awaitable<void> dns_worker::tcp_accept_loop(asio::ip::tcp::acceptor& acc, bool secure_listener) {
    while (!owner_stopping_) {
        std::error_code ec;
        auto sock = co_await acc.async_accept(asio::redirect_error(asio::use_awaitable, ec));
        if (ec) {
            if (owner_stopping_ || ec == asio::error::operation_aborted) {
                break;
            }
            continue;
        }
        auto shared_sock = std::make_shared<asio::ip::tcp::socket>(std::move(sock));
        active_tcp_sockets_.insert(shared_sock);
        asio::co_spawn(io_, handle_tcp_dns_client(std::move(shared_sock), secure_listener), asio::detached);
    }
    co_return;
}

asio::awaitable<void> dns_worker::handle_tcp_dns_client(std::shared_ptr<asio::ip::tcp::socket> sock, bool secure_listener) {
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

    while (!owner_stopping_) {
        std::array<std::uint8_t, 2> len_buf{};
        arm_timeout();
        co_await asio::async_read(*sock, asio::buffer(len_buf), asio::redirect_error(asio::use_awaitable, ec));
        idle_timer.cancel();
        if (ec || owner_stopping_) {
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
        if (ec || owner_stopping_) {
            break;
        }

        auto reply = co_await handle_dns_request(std::move(req), secure_listener, false);
        if (reply.empty() || reply.size() > 65535 || owner_stopping_) {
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
            if (!owner_stopping_) {
                auto& counters = secure_listener ? own_metrics_.secure_listener_ : own_metrics_.main_listener_;
                if (is_expected_client_disconnect(ec)) {
                    counters.canceled_total_.fetch_add(1, std::memory_order_relaxed);
                } else {
                    counters.err_total_.fetch_add(1, std::memory_order_relaxed);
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

asio::awaitable<void> dns_worker::admin_accept_loop() {
    while (!owner_stopping_) {
        std::error_code ec;
        auto sock = co_await admin_tcp_.async_accept(asio::redirect_error(asio::use_awaitable, ec));
        if (ec) {
            if (owner_stopping_ || ec == asio::error::operation_aborted) {
                break;
            }
            continue;
        }
        auto shared_sock = std::make_shared<asio::ip::tcp::socket>(std::move(sock));
        active_tcp_sockets_.insert(shared_sock);
        asio::co_spawn(io_, handle_admin_http_client(std::move(shared_sock)), asio::detached);
    }
    co_return;
}

asio::awaitable<void> dns_worker::handle_admin_http_client(std::shared_ptr<asio::ip::tcp::socket> sock) {
    std::error_code ec;
    sock->set_option(asio::ip::tcp::no_delay(true), ec);

    // Absolute request completion deadline to prevent slowloris connections on :5308.
    asio::steady_timer deadline_timer(io_);
    deadline_timer.expires_after(admin_http_timeout);
    deadline_timer.async_wait([sock](const std::error_code& tec) {
        if (!tec) {
            close_tcp_socket(*sock);
        }
    });

    // Read in small fixed chunks up to max_admin_http_head_bytes + 1 (no untrusted pre-allocation).
    std::string req_buf;
    std::array<char, 1024> chunk{};
    http_request_head head;
    http_parse_status status = http_parse_status::need_input;

    while (!owner_stopping_ && status == http_parse_status::need_input) {
        const std::size_t n = co_await sock->async_read_some(asio::buffer(chunk), asio::redirect_error(asio::use_awaitable, ec));
        if (ec || n == 0 || owner_stopping_) {
            break;
        }
        req_buf.append(chunk.data(), n);
        status = parse_http_request_head(req_buf, head);
    }

    if (!owner_stopping_ && status != http_parse_status::need_input) {
        std::string resp;
        if (status == http_parse_status::complete) {
            resp = dispatch_admin_http(head, all_metrics_);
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

asio::awaitable<std::vector<std::uint8_t>> dns_worker::handle_dns_request(std::vector<std::uint8_t> req, bool secure_listener, bool is_udp) {
    auto& counters = secure_listener ? own_metrics_.secure_listener_ : own_metrics_.main_listener_;
    in_flight_guard guard(counters);

    parsed_query q;
    if (!parse_query(req, q)) {
        counters.err_total_.fetch_add(1, std::memory_order_relaxed);
        guard.suppress_latency();
        co_return std::vector<std::uint8_t>{};
    }

    std::vector<std::uint8_t> reply = secure_listener ? (co_await route_secure_query(q, req)) : (co_await route_main_query(q, req));

    if (is_udp && !reply.empty()) {
        const std::uint16_t max_udp = q.has_edns_ ? std::clamp<std::uint16_t>(q.edns_udp_size_, 512, 1232) : 512;
        if (reply.size() > max_udp) {
            response_info info;
            const std::uint8_t rcode = inspect_response(reply, q.qtype_, info) ? info.rcode_ : dns_rcode_noerror;
            reply = build_truncated_reply(q, req, rcode);
        }
    }
    co_return reply;
}

asio::awaitable<dns_worker::resolve_outcome> dns_worker::resolve_unbound(unbound_client& client, const parsed_query& q, std::span<const std::uint8_t> raw_req, std::chrono::milliseconds timeout, bool is_secure) {
    resolve_outcome out;
    auto ur = co_await client.async_resolve(q.qname_, q.qtype_, q.qclass_, timeout);
    if (ur.canceled_) {
        out.canceled_ = true;
        co_return out;
    }
    if (ur.timed_out_ || !ur.ok_) {
        out.timed_out_ = ur.timed_out_;
        co_return out;
    }

    // Strict DNSSEC fail-closed invariant: never leak answer records on bogus validation.
    if (is_secure && ur.bogus_) {
        out.ok_ = true;
        out.bogus_ = true;
        out.rcode_ = dns_rcode_servfail;
        out.packet_ = build_empty_reply(q, raw_req, dns_rcode_servfail);
        (void)inspect_response(out.packet_, q.qtype_, out.info_);
        co_return out;
    }

    if (!ur.answer_packet_.empty()) {
        out.packet_ = std::move(ur.answer_packet_);
        rewrite_id_and_clamp_ttl(out.packet_, q.id_);
        normalize_reply_flags(out.packet_, q.rd());
        if (inspect_response(out.packet_, q.qtype_, out.info_)) {
            out.ok_ = true;
            out.rcode_ = out.info_.rcode_;
            co_return out;
        }
    }

    out.ok_ = true;
    out.rcode_ = static_cast<std::uint8_t>(ur.rcode_ & 0x0F);
    out.packet_ = build_empty_reply(q, raw_req, out.rcode_);
    (void)inspect_response(out.packet_, q.qtype_, out.info_);
    co_return out;
}

asio::awaitable<dns_worker::resolve_outcome> dns_worker::resolve_secure_cached(const parsed_query& q, std::span<const std::uint8_t> raw_req) {
    const dns_lru_cache::key cache_key{q.qname_, q.qtype_, q.qclass_};
    if (auto cached = secure_cache_.get(cache_key); cached.has_value()) {
        resolve_outcome hit;
        hit.packet_ = std::move(*cached);
        rewrite_id_and_clamp_ttl(hit.packet_, q.id_);
        normalize_reply_flags(hit.packet_, q.rd());
        if (inspect_response(hit.packet_, q.qtype_, hit.info_)) {
            hit.ok_ = true;
            hit.rcode_ = hit.info_.rcode_;
            co_return hit;
        }
    }

    if (!secure_unbound_ || !secure_unbound_->is_ready()) {
        resolve_outcome fail;
        co_return fail;
    }

    auto res = co_await resolve_unbound(*secure_unbound_, q, raw_req, secure_resolve_timeout, true);
    if (res.ok_ && !res.bogus_ && (res.rcode_ == dns_rcode_noerror || res.rcode_ == dns_rcode_nxdomain) && res.info_.has_ttl_ && res.info_.min_ttl_ > 0) {
        const std::uint32_t ttl = std::min(res.info_.min_ttl_, max_shard_cache_ttl);
        secure_cache_.put(cache_key, res.packet_, ttl);
    }
    co_return res;
}

asio::awaitable<dns_worker::auto_forward_outcome> dns_worker::exchange_auto_forward(const parsed_query& q, std::span<const std::uint8_t> raw_req, std::chrono::milliseconds budget) {
    auto_forward_outcome out;
    if (!auto_forward_client_ || !auto_forward_circuit_) {
        co_return out;
    }

    circuit_breaker::permit permit;
    if (!auto_forward_circuit_->acquire(permit)) {
        co_return out;
    }

    const auto deadline = std::chrono::steady_clock::now() + budget;
    std::string last_cause = "auto_forward unavailable";
    std::vector<std::uint8_t> req_copy(raw_req.begin(), raw_req.end());

    for (int attempt = 0; attempt < 2; ++attempt) {
        const auto now = std::chrono::steady_clock::now();
        if (now >= deadline) {
            last_cause = "budget exceeded";
            break;
        }
        const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
        const auto attempt_timeout = std::min(auto_forward_attempt_timeout, remaining);

        auto tcp_res = co_await auto_forward_client_->async_exchange(req_copy, attempt_timeout);
        if (tcp_res.canceled_ || owner_stopping_) {
            auto_forward_circuit_->release(permit);
            out.canceled_ = true;
            co_return out;
        }
        if (tcp_res.ok_) {
            response_info info;
            if (inspect_response(tcp_res.response_, q.qtype_, info) && info.is_response_) {
                if (info.rcode_ != dns_rcode_servfail && info.rcode_ != dns_rcode_refused) {
                    auto_forward_circuit_->succeed();
                    rewrite_id_and_clamp_ttl(tcp_res.response_, q.id_);
                    normalize_reply_flags(tcp_res.response_, q.rd());
                    out.ok_ = true;
                    out.info_ = std::move(info);
                    out.packet_ = std::move(tcp_res.response_);
                    co_return out;
                }
                last_cause = std::string("upstream returned ") + rcode_name(info.rcode_);
            } else {
                last_cause = "invalid DNS response";
            }
        } else {
            last_cause = tcp_res.error_;
        }
    }

    auto_forward_circuit_->fail(permit, last_cause);
    co_return out;
}

asio::awaitable<std::vector<std::uint8_t>> dns_worker::route_secure_query(const parsed_query& q, std::span<const std::uint8_t> raw_req) {
    if (q.qtype_ == dns_type_aaaa) {
        own_metrics_.inc_decision(decision_kind::secure_listener_rejected_ipv6);
        co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
    }
    if (q.qtype_ == dns_type_any) {
        co_return build_empty_reply(q, raw_req, dns_rcode_refused);
    }
    own_metrics_.inc_decision(decision_kind::secure_listener);
    auto res = co_await resolve_secure_cached(q, raw_req);
    if (res.ok_ && !res.packet_.empty()) {
        co_return std::move(res.packet_);
    }
    if (res.canceled_) {
        own_metrics_.secure_listener_.canceled_total_.fetch_add(1, std::memory_order_relaxed);
    } else {
        own_metrics_.secure_listener_.err_total_.fetch_add(1, std::memory_order_relaxed);
    }
    co_return build_empty_reply(q, raw_req, dns_rcode_servfail);
}

asio::awaitable<std::vector<std::uint8_t>> dns_worker::route_main_query(const parsed_query& q, std::span<const std::uint8_t> raw_req) {
    adopt_rules_if_published();

    if (q.qtype_ == dns_type_aaaa) {
        own_metrics_.inc_decision(decision_kind::rejected_ipv6);
        co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
    }
    if (q.qtype_ == dns_type_https) {
        own_metrics_.inc_decision(decision_kind::rejected_https);
        co_return build_empty_reply(q, raw_req, dns_rcode_noerror);
    }
    if (q.qtype_ == dns_type_any) {
        co_return build_empty_reply(q, raw_req, dns_rcode_refused);
    }
    if (private_domains_ && private_domains_->match(q.qname_)) {
        own_metrics_.inc_decision(decision_kind::rejected_private);
        co_return build_empty_reply(q, raw_req, dns_rcode_nxdomain);
    }

    const auto rules = current_rules_;
    if (rules && rules->direct_domains_ && rules->direct_domains_->match(q.qname_)) {
        own_metrics_.inc_decision(decision_kind::direct);
        auto res = co_await resolve_secure_cached(q, raw_req);
        if (res.ok_ && !res.packet_.empty()) {
            co_return std::move(res.packet_);
        }
        own_metrics_.main_listener_.err_total_.fetch_add(1, std::memory_order_relaxed);
        co_return build_empty_reply(q, raw_req, dns_rcode_servfail);
    }

    if (rules && rules->proxy_domains_ && rules->proxy_domains_->match(q.qname_)) {
        own_metrics_.inc_decision(decision_kind::proxy);
        if (!cfg_.auto_enabled_) {
            own_metrics_.inc_decision(decision_kind::proxy_unavailable);
            co_return build_empty_reply(q, raw_req, dns_rcode_servfail);
        }
        if (q.qtype_ == dns_type_a) {
            own_metrics_.inc_decision(decision_kind::fakeip_attempt);
        }
        auto af = co_await exchange_auto_forward(q, raw_req, auto_forward_budget);
        if (af.ok_ && !af.packet_.empty()) {
            if (q.qtype_ == dns_type_a && af.info_.rcode_ == dns_rcode_noerror && af.info_.has_wanted_answer_) {
                own_metrics_.inc_decision(decision_kind::fakeip_answer);
            }
            co_return std::move(af.packet_);
        }
        // Strict fail-closed for proxy domains: never fall back to real IP.
        if (af.canceled_) {
            own_metrics_.main_listener_.canceled_total_.fetch_add(1, std::memory_order_relaxed);
        }
        co_return build_empty_reply(q, raw_req, dns_rcode_servfail);
    }

    own_metrics_.inc_decision(decision_kind::unknown);
    if (q.qtype_ != dns_type_a) {
        auto res = co_await resolve_secure_cached(q, raw_req);
        if (res.ok_ && !res.packet_.empty()) {
            co_return std::move(res.packet_);
        }
        own_metrics_.main_listener_.err_total_.fetch_add(1, std::memory_order_relaxed);
        co_return build_empty_reply(q, raw_req, dns_rcode_servfail);
    }

    // Unknown A query: plaintext CN classification first (2s threshold), fallback to secure resolver.
    resolve_outcome rec_res;
    resolve_outcome sec_res;
    bool used_secure_fallback = false;

    if (recursive_unbound_ && recursive_unbound_->is_ready()) {
        rec_res = co_await resolve_unbound(*recursive_unbound_, q, raw_req, recursive_fallback_timeout, false);
    }
    if (!rec_res.ok_) {
        sec_res = co_await resolve_secure_cached(q, raw_req);
        used_secure_fallback = true;
    }

    const resolve_outcome& probe = used_secure_fallback ? sec_res : rec_res;
    if (probe.ok_ && !probe.bogus_ && probe.rcode_ == dns_rcode_noerror && !probe.info_.ipv4_answers_.empty() && cn_cidrs_) {
        for (std::uint32_t ip : probe.info_.ipv4_answers_) {
            if (cn_cidrs_->contains(ip)) {
                own_metrics_.inc_decision(decision_kind::classified_domestic);
                co_return probe.packet_;
            }
        }
    }

    own_metrics_.inc_decision(decision_kind::classified_overseas);
    if (!used_secure_fallback) {
        sec_res = co_await resolve_secure_cached(q, raw_req);
    }
    if (!sec_res.ok_ || sec_res.packet_.empty()) {
        if (sec_res.canceled_) {
            own_metrics_.main_listener_.canceled_total_.fetch_add(1, std::memory_order_relaxed);
        } else {
            own_metrics_.main_listener_.err_total_.fetch_add(1, std::memory_order_relaxed);
        }
        co_return build_empty_reply(q, raw_req, dns_rcode_servfail);
    }
    if (sec_res.bogus_) {
        co_return std::move(sec_res.packet_);
    }
    if (!cfg_.auto_enabled_) {
        own_metrics_.inc_decision(decision_kind::secure_non_cn);
        co_return std::move(sec_res.packet_);
    }

    if (sec_res.rcode_ == dns_rcode_noerror && !sec_res.info_.ipv4_answers_.empty()) {
        own_metrics_.inc_decision(decision_kind::validated_foreign);
        own_metrics_.inc_decision(decision_kind::fakeip_attempt);
        auto af = co_await exchange_auto_forward(q, raw_req, auto_forward_budget);
        if (af.ok_ && af.info_.rcode_ == dns_rcode_noerror && af.info_.has_wanted_answer_) {
            own_metrics_.inc_decision(decision_kind::fakeip_answer);
            co_return std::move(af.packet_);
        }
        own_metrics_.inc_decision(decision_kind::fallback_reuse_real);
        rewrite_id_and_clamp_ttl(sec_res.packet_, q.id_, fallback_real_ip_ttl);
        co_return std::move(sec_res.packet_);
    }

    // NXDOMAIN / NODATA / SERVFAIL from validated resolver: return directly without calling Mihomo.
    co_return std::move(sec_res.packet_);
}

// ---------- worker_group ----------

worker_group::~worker_group() {
    if (!joined_) {
        request_stop();
        try {
            join();
        } catch (...) {
        }
    }
}

void worker_group::add(dns_worker& member) {
    if (started_) {
        throw std::logic_error("worker_group members must be added before start");
    }
    members_.push_back(&member);
}

bool worker_group::start() {
    if (started_) {
        throw std::logic_error("worker_group can only be started once");
    }
    started_ = true;
    try {
        for (auto* member : members_) {
            member->start();
        }
        for (auto* member : members_) {
            if (!member->wait_until_ready()) {
                request_stop();
                return false;
            }
        }
        return true;
    } catch (...) {
        request_stop();
        throw;
    }
}

bool worker_group::serve() {
    if (!started_) {
        throw std::logic_error("worker_group must be started before serve");
    }
    if (serving_) {
        throw std::logic_error("worker_group can only serve once");
    }
    serving_ = true;
    try {
        for (auto* member : members_) {
            member->request_serve();
        }
        for (auto* member : members_) {
            if (!member->wait_until_serving()) {
                request_stop();
                return false;
            }
        }
        return true;
    } catch (...) {
        request_stop();
        throw;
    }
}

void worker_group::request_stop() noexcept {
    for (auto* member : members_) {
        member->request_stop();
    }
}

void worker_group::join() {
    for (const auto* member : members_) {
        if (member->is_current_thread()) {
            throw std::logic_error("cannot join worker_group from one of its member workers");
        }
    }
    if (joined_) {
        return;
    }
    request_stop();
    for (auto* member : members_) {
        member->join();
    }
    joined_ = true;
}

}  // namespace veladns
