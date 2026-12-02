#pragma once

#include <functional>
#include <memory>
#include <string>
#include <vector>

#include <asio.hpp>
#include <asio/posix/stream_descriptor.hpp>

#include "domain_rules.hpp"
#include "logger.hpp"

namespace veladns {

// Watches /data via Linux inotify (200ms debounce) on the single Asio io_context,
// validates & sanitizes user direct.txt / proxy.txt (without touching read-only bundled rules),
// and delivers updated immutable rule_snapshot instances directly via callback.
class rule_publisher final {
public:
    using update_callback = std::function<void(std::shared_ptr<const rule_snapshot>)>;

    rule_publisher(asio::io_context& io, std::string direct_path, std::string proxy_path, const logger& log, update_callback on_update = {});
    ~rule_publisher();

    rule_publisher(const rule_publisher&) = delete;
    rule_publisher& operator=(const rule_publisher&) = delete;

    void set_on_update(update_callback on_update) {
        on_update_ = std::move(on_update);
    }

    [[nodiscard]] bool load_initial(std::shared_ptr<const rule_snapshot>& out_snapshot, std::string& error);
    [[nodiscard]] bool start(std::string& error);
    void stop() noexcept;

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
    update_callback on_update_{};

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
