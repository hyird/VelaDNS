#pragma once

#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

#include <asio.hpp>
#include <asio/posix/stream_descriptor.hpp>

#include "domain_rules.hpp"
#include "hosts_matcher.hpp"
#include "logger.hpp"

namespace veladns {

// Watches /data via Linux inotify (200ms debounce) on the single Asio io_context,
// non-destructively parses user hosts.txt / direct.txt / realip.txt / proxy.txt
// (without modifying user files on disk), and publishes immutable rule_snapshot updates.
class rule_publisher final {
public:
    using update_callback = std::function<void(std::shared_ptr<const rule_snapshot>)>;

    rule_publisher(asio::io_context& io, std::string data_dir, const logger& log);
    ~rule_publisher();

    rule_publisher(const rule_publisher&) = delete;
    rule_publisher& operator=(const rule_publisher&) = delete;

    void set_on_update(update_callback on_update) {
        on_update_ = std::move(on_update);
    }

    [[nodiscard]] bool load_initial(std::shared_ptr<const rule_snapshot>& out_snapshot, std::string& error, std::string_view defaults_dir = {});
    [[nodiscard]] bool start(std::string& error);
    void stop() noexcept;

private:
    asio::awaitable<void> watch_loop();
    void drain_inotify_events(
        std::vector<char>& buf,
        const std::string& hosts_name,
        const std::string& direct_name,
        const std::string& realip_name,
        const std::string& proxy_name);
    void schedule_reload(bool hosts, bool direct, bool realip, bool proxy);
    void perform_reload();
    [[nodiscard]] bool reload_rule_file(
        managed_rule_file& file,
        std::shared_ptr<const domain_matcher>& target,
        bool is_initial,
        bool& out_changed,
        std::string& error,
        std::string_view initial_defaults_dir = {});

    asio::io_context& io_;
    std::string data_dir_{};
    managed_hosts_file hosts_file_;
    managed_rule_file direct_file_;
    managed_rule_file realip_file_;
    managed_rule_file proxy_file_;
    const logger& log_;
    update_callback on_update_{};

    std::shared_ptr<const hosts_matcher> current_hosts_{};
    std::shared_ptr<const domain_matcher> current_direct_{};
    std::shared_ptr<const domain_matcher> current_realip_{};
    std::shared_ptr<const domain_matcher> current_proxy_{};

    int inotify_fd_{-1};
    std::unique_ptr<asio::posix::stream_descriptor> desc_{};
    asio::steady_timer debounce_timer_;
    bool pending_hosts_{false};
    bool pending_direct_{false};
    bool pending_realip_{false};
    bool pending_proxy_{false};
    bool stopped_{false};
};

}  // namespace veladns
