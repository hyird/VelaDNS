#include "rule_publisher.hpp"

#include <sys/inotify.h>
#include <unistd.h>

#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <utility>

namespace veladns {

namespace {

constexpr auto reload_debounce = std::chrono::milliseconds(200);

}  // namespace

rule_publisher::rule_publisher(asio::io_context& io, std::string data_dir, const logger& log) :
    io_(io),
    data_dir_(std::filesystem::absolute(data_dir).lexically_normal().string()),
    hosts_file_((std::filesystem::path(data_dir_) / "hosts.txt").string()),
    direct_file_((std::filesystem::path(data_dir_) / "direct.txt").string()),
    realip_file_((std::filesystem::path(data_dir_) / "realip.txt").string()),
    proxy_file_((std::filesystem::path(data_dir_) / "proxy.txt").string()),
    log_(log),
    debounce_timer_(io) {}

rule_publisher::~rule_publisher() {
    stop();
}

bool rule_publisher::reload_rule_file(
    managed_rule_file& file,
    std::shared_ptr<const domain_matcher>& target,
    bool is_initial,
    bool& out_changed,
    std::string& error,
    std::string_view initial_defaults_dir) {
    out_changed = false;
    std::shared_ptr<const domain_matcher> next_matcher;
    rule_stats stats{};
    std::size_t accepted = 0;
    bool unchanged = false;
    std::string warning;
    if (!file.reload(next_matcher, stats, accepted, unchanged, warning, error, initial_defaults_dir)) {
        if (!is_initial) {
            log_.warn("rule file reload failed file=%s err=%s", file.path().c_str(), error.c_str());
        }
        return false;
    }
    if (!warning.empty()) {
        log_.warn("rule file reload warning file=%s msg=%s", file.path().c_str(), warning.c_str());
    } else if (stats.rejected_ > 0) {
        log_.warn("rule file skipped invalid lines file=%s accepted=%zu rejected=%zu", file.path().c_str(), accepted, stats.rejected_);
    }
    if (next_matcher) {
        target = std::move(next_matcher);
        out_changed = true;
        if (!is_initial && !unchanged && stats.rejected_ == 0) {
            log_.info("rule file reloaded file=%s accepted=%zu", file.path().c_str(), accepted);
        }
    }
    return true;
}

bool rule_publisher::load_initial(std::shared_ptr<const rule_snapshot>& out_snapshot, std::string& error, std::string_view defaults_dir) {
    {
        hosts_stats hstats{};
        bool unchanged = false;
        std::string warning;
        if (!hosts_file_.reload(current_hosts_, hstats, unchanged, warning, error, defaults_dir)) {
            return false;
        }
        if (!warning.empty()) {
            log_.warn("hosts file load warning file=%s msg=%s", hosts_file_.path().c_str(), warning.c_str());
        } else if (hstats.rejected_ > 0) {
            log_.warn("hosts file skipped invalid lines file=%s accepted=%zu rejected=%zu", hosts_file_.path().c_str(), hstats.accepted_, hstats.rejected_);
        }
    }
    bool ignored_changed = false;
    if (!reload_rule_file(direct_file_, current_direct_, true, ignored_changed, error, defaults_dir) ||
        !reload_rule_file(realip_file_, current_realip_, true, ignored_changed, error, defaults_dir) ||
        !reload_rule_file(proxy_file_, current_proxy_, true, ignored_changed, error, defaults_dir)) {
        return false;
    }

    auto snap = std::make_shared<rule_snapshot>();
    snap->hosts_ = current_hosts_;
    snap->direct_domains_ = current_direct_;
    snap->realip_domains_ = current_realip_;
    snap->user_proxy_domains_ = current_proxy_;
    out_snapshot = std::move(snap);
    return true;
}

bool rule_publisher::start(std::string& error) {
    inotify_fd_ = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (inotify_fd_ < 0) {
        error = std::string("inotify_init1: ") + std::strerror(errno);
        return false;
    }
    if (::inotify_add_watch(inotify_fd_, data_dir_.c_str(), IN_CLOSE_WRITE | IN_MODIFY | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_MOVED_FROM) < 0) {
        error = "inotify_add_watch(" + data_dir_ + "): " + std::strerror(errno);
        ::close(inotify_fd_);
        inotify_fd_ = -1;
        return false;
    }
    desc_ = std::make_unique<asio::posix::stream_descriptor>(io_, inotify_fd_);
    stopped_ = false;
    asio::co_spawn(io_, watch_loop(), asio::detached);
    return true;
}

void rule_publisher::stop() noexcept {
    if (stopped_) {
        return;
    }
    stopped_ = true;
    debounce_timer_.cancel();
    if (desc_) {
        std::error_code ec;
        desc_->close(ec);
        desc_.reset();
        inotify_fd_ = -1;
    } else if (inotify_fd_ >= 0) {
        ::close(inotify_fd_);
        inotify_fd_ = -1;
    }
}

void rule_publisher::drain_inotify_events(
    std::vector<char>& buf,
    const std::string& hosts_name,
    const std::string& direct_name,
    const std::string& realip_name,
    const std::string& proxy_name) {
    while (true) {
        const ssize_t len = ::read(inotify_fd_, buf.data(), buf.size());
        if (len < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            log_.warn("rule file watcher read error: %s", std::strerror(errno));
            break;
        }
        if (len == 0) {
            break;
        }
        bool hit_hosts = false;
        bool hit_direct = false;
        bool hit_realip = false;
        bool hit_proxy = false;
        ssize_t offset = 0;
        while (offset < len) {
            struct inotify_event ev{};
            std::memcpy(&ev, buf.data() + offset, sizeof(ev));
            if (ev.len > 0) {
                const char* raw_name = buf.data() + offset + sizeof(ev);
                const std::string_view name(raw_name, ::strnlen(raw_name, ev.len));
                if (name == hosts_name) {
                    hit_hosts = true;
                } else if (name == direct_name) {
                    hit_direct = true;
                } else if (name == realip_name) {
                    hit_realip = true;
                } else if (name == proxy_name) {
                    hit_proxy = true;
                }
            }
            offset += static_cast<ssize_t>(sizeof(ev) + ev.len);
        }
        if (hit_hosts || hit_direct || hit_realip || hit_proxy) {
            schedule_reload(hit_hosts, hit_direct, hit_realip, hit_proxy);
        }
    }
}

asio::awaitable<void> rule_publisher::watch_loop() {
    const std::string hosts_name = std::filesystem::path(hosts_file_.path()).filename().string();
    const std::string direct_name = std::filesystem::path(direct_file_.path()).filename().string();
    const std::string realip_name = std::filesystem::path(realip_file_.path()).filename().string();
    const std::string proxy_name = std::filesystem::path(proxy_file_.path()).filename().string();

    std::vector<char> buf(4096);
    while (!stopped_) {
        std::error_code ec;
        co_await desc_->async_wait(asio::posix::stream_descriptor::wait_read, asio::redirect_error(asio::use_awaitable, ec));
        if (ec || stopped_) {
            break;
        }
        drain_inotify_events(buf, hosts_name, direct_name, realip_name, proxy_name);
    }
    co_return;
}

void rule_publisher::schedule_reload(bool hosts, bool direct, bool realip, bool proxy) {
    pending_hosts_ = pending_hosts_ || hosts;
    pending_direct_ = pending_direct_ || direct;
    pending_realip_ = pending_realip_ || realip;
    pending_proxy_ = pending_proxy_ || proxy;
    debounce_timer_.expires_after(reload_debounce);
    debounce_timer_.async_wait([this](const std::error_code& ec) {
        if (!ec && !stopped_) {
            perform_reload();
        }
    });
}

void rule_publisher::perform_reload() {
    const bool do_hosts = pending_hosts_;
    const bool do_direct = pending_direct_;
    const bool do_realip = pending_realip_;
    const bool do_proxy = pending_proxy_;
    pending_hosts_ = false;
    pending_direct_ = false;
    pending_realip_ = false;
    pending_proxy_ = false;

    bool changed = false;
    if (do_hosts) {
        std::shared_ptr<const hosts_matcher> next_hosts;
        hosts_stats hstats{};
        bool unchanged = false;
        std::string warning;
        std::string err;
        if (!hosts_file_.reload(next_hosts, hstats, unchanged, warning, err)) {
            log_.warn("hosts file reload failed file=%s err=%s", hosts_file_.path().c_str(), err.c_str());
        } else {
            if (!warning.empty()) {
                log_.warn("hosts file reload warning file=%s msg=%s", hosts_file_.path().c_str(), warning.c_str());
            } else if (hstats.rejected_ > 0) {
                log_.warn("hosts file skipped invalid lines file=%s accepted=%zu rejected=%zu", hosts_file_.path().c_str(), hstats.accepted_, hstats.rejected_);
            }
            if (next_hosts) {
                current_hosts_ = std::move(next_hosts);
                changed = true;
                if (!unchanged && hstats.rejected_ == 0) {
                    log_.info("hosts file reloaded file=%s accepted=%zu", hosts_file_.path().c_str(), hstats.accepted_);
                }
            }
        }
    }

    std::string err;
    bool file_changed = false;
    if (do_direct && reload_rule_file(direct_file_, current_direct_, false, file_changed, err) && file_changed) {
        changed = true;
    }
    err.clear();
    if (do_realip && reload_rule_file(realip_file_, current_realip_, false, file_changed, err) && file_changed) {
        changed = true;
    }
    err.clear();
    if (do_proxy && reload_rule_file(proxy_file_, current_proxy_, false, file_changed, err) && file_changed) {
        changed = true;
    }

    if (changed && on_update_) {
        auto snap = std::make_shared<rule_snapshot>();
        snap->hosts_ = current_hosts_;
        snap->direct_domains_ = current_direct_;
        snap->realip_domains_ = current_realip_;
        snap->user_proxy_domains_ = current_proxy_;
        on_update_(std::move(snap));
    }
}

}  // namespace veladns
