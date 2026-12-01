#pragma once

#include <chrono>
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

#include <asio.hpp>
#include <asio/posix/stream_descriptor.hpp>
#include <unbound.h>

#include "logger.hpp"

namespace veladns {

struct unbound_result final {
    bool ok_{false};
    bool timed_out_{false};
    bool canceled_{false};
    int ub_err_{0};
    int rcode_{2};
    bool havedata_{false};
    bool nxdomain_{false};
    bool secure_{false};
    bool bogus_{false};
    std::string why_bogus_{};
    std::vector<std::uint8_t> answer_packet_{};
};

struct unbound_options final {
    bool validating_{false};
    int verbosity_{0};
    std::uint16_t forward_port_{0};
    std::string trust_anchor_file_{};
    int msg_cache_mb_{4};
    int rrset_cache_mb_{8};
    int key_cache_mb_{2};
};

// Worker-local asynchronous libunbound wrapper bridged into an Asio io_context via ub_fd().
class unbound_client final {
public:
    unbound_client(asio::io_context& io, const logger& log);
    ~unbound_client();

    unbound_client(const unbound_client&) = delete;
    unbound_client& operator=(const unbound_client&) = delete;

    [[nodiscard]] bool init(const unbound_options& cfg, std::string& error);
    void stop() noexcept;

    [[nodiscard]] bool is_ready() const noexcept {
        return ready_;
    }

    [[nodiscard]] asio::awaitable<unbound_result> async_resolve(std::string qname, std::uint16_t qtype, std::uint16_t qclass, std::chrono::milliseconds timeout);

private:
    struct request final {
        bool completed_{false};
        int async_id_{0};
        unbound_result result_{};
        asio::steady_timer wakeup_;

        explicit request(asio::io_context& io) :
            wakeup_(io) {}
    };

    static void on_ub_complete(void* mydata, int err, struct ub_result* result);
    asio::awaitable<void> poll_loop();

    asio::io_context& io_;
    const logger& log_;
    ub_ctx* ctx_{nullptr};
    std::unique_ptr<asio::posix::stream_descriptor> fd_desc_{};
    bool ready_{false};
    bool stopping_{false};
    std::shared_ptr<bool> alive_{std::make_shared<bool>(true)};
    std::unordered_map<request*, std::shared_ptr<request>> in_flight_{};
};

}  // namespace veladns
