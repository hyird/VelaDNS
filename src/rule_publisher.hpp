#pragma once

#include <atomic>
#include <cstddef>
#include <memory>
#include <string>
#include <vector>

#include <asio.hpp>
#include <asio/posix/stream_descriptor.hpp>

#include "domain_rules.hpp"
#include "logger.hpp"

namespace veladns {

// Cache-line aligned lock-free mailbox for one homogeneous worker.
// Publisher prepares all worker nodes before committing via noexcept atomic exchange;
// each worker checks pending_ with a single relaxed load on its hot path.
struct alignas(64) rule_mailbox final {
    rule_mailbox() noexcept = default;
    ~rule_mailbox() {
        delete pending_.exchange(nullptr, std::memory_order_acq_rel);
    }

    rule_mailbox(const rule_mailbox&) = delete;
    rule_mailbox& operator=(const rule_mailbox&) = delete;

    // Fast path: single relaxed load; only exchanges when a fresh snapshot has been published.
    bool adopt_into(std::shared_ptr<const rule_snapshot>& current) noexcept {
        if (pending_.load(std::memory_order_relaxed) == nullptr) {
            return false;
        }
        auto* node = pending_.exchange(nullptr, std::memory_order_acq_rel);
        if (node == nullptr) {
            return false;
        }
        std::unique_ptr<std::shared_ptr<const rule_snapshot>> owned(node);
        current = std::move(*owned);
        return true;
    }

    std::atomic<std::shared_ptr<const rule_snapshot>*> pending_{nullptr};
};

// Runs on the coordinator io_context (off all worker threads): watches /data via Linux inotify
// with 200ms debounce, validates & sanitizes direct.txt / proxy.txt, builds immutable snapshots,
// and publishes them atomically to every homogeneous worker mailbox (Prepare-Commit).
class rule_publisher final {
public:
    rule_publisher(asio::io_context& io, std::string direct_path, std::string proxy_path, std::vector<std::string> proxy_includes, std::size_t worker_count, const logger& log);
    ~rule_publisher();

    rule_publisher(const rule_publisher&) = delete;
    rule_publisher& operator=(const rule_publisher&) = delete;

    [[nodiscard]] bool load_initial(std::shared_ptr<const rule_snapshot>& out_snapshot, std::string& error);
    [[nodiscard]] bool start(std::string& error);
    void stop() noexcept;

    [[nodiscard]] rule_mailbox& mailbox(std::size_t worker_index) noexcept {
        return *mailboxes_[worker_index];
    }

    [[nodiscard]] std::size_t worker_count() const noexcept {
        return mailboxes_.size();
    }

    void publish(std::shared_ptr<const rule_snapshot> snapshot);

private:
    asio::awaitable<void> watch_loop();
    void drain_inotify_events(std::vector<char>& buf, const std::string& direct_name, const std::string& proxy_name);
    void schedule_reload(bool direct, bool proxy);
    void perform_reload();

    asio::io_context& io_;
    managed_rule_file direct_file_;
    managed_rule_file proxy_file_;
    const logger& log_;

    std::vector<std::unique_ptr<rule_mailbox>> mailboxes_{};
    std::shared_ptr<const domain_matcher> current_direct_{};
    std::shared_ptr<const domain_matcher> current_proxy_{};

    int inotify_fd_{-1};
    int watch_wd_{-1};
    std::unique_ptr<asio::posix::stream_descriptor> desc_{};
    asio::steady_timer debounce_timer_;
    bool pending_direct_{false};
    bool pending_proxy_{false};
    bool stopped_{false};
};

}  // namespace veladns
