#include "rule_publisher.hpp"

#include <sys/inotify.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <utility>

namespace veladns {

namespace {

constexpr auto reload_debounce = std::chrono::milliseconds(200);

}  // namespace

rule_publisher::rule_publisher(asio::io_context& io, std::string direct_path, std::string proxy_path, std::vector<std::string> proxy_includes, std::size_t worker_count, const logger& log) :
    io_(io),
    direct_file_(std::move(direct_path), {}),
    proxy_file_(std::move(proxy_path), std::move(proxy_includes)),
    log_(log),
    debounce_timer_(io) {
    mailboxes_.reserve(worker_count);
    for (std::size_t i = 0; i < worker_count; ++i) {
        mailboxes_.push_back(std::make_unique<rule_mailbox>());
    }
}

rule_publisher::~rule_publisher() {
    stop();
}

bool rule_publisher::load_initial(std::shared_ptr<const rule_snapshot>& out_snapshot, std::string& error) {
    rule_stats stats{};
    std::size_t accepted = 0;
    bool unchanged = false;
    if (!direct_file_.reload(current_direct_, stats, accepted, unchanged, error)) {
        return false;
    }
    if (!proxy_file_.reload(current_proxy_, stats, accepted, unchanged, error)) {
        return false;
    }
    auto snap = std::make_shared<rule_snapshot>();
    snap->direct_domains_ = current_direct_;
    snap->proxy_domains_ = current_proxy_;
    out_snapshot = std::move(snap);
    return true;
}

void rule_publisher::publish(std::shared_ptr<const rule_snapshot> snapshot) {
    // Prepare phase: allocate all worker mailbox nodes before mutating any worker slot.
    std::vector<std::unique_ptr<std::shared_ptr<const rule_snapshot>>> nodes;
    nodes.reserve(mailboxes_.size());
    for (std::size_t i = 0; i < mailboxes_.size(); ++i) {
        nodes.push_back(std::make_unique<std::shared_ptr<const rule_snapshot>>(snapshot));
    }
    // Commit phase (noexcept): exchange into every homogeneous worker mailbox.
    for (std::size_t i = 0; i < mailboxes_.size(); ++i) {
        std::unique_ptr<std::shared_ptr<const rule_snapshot>> superseded(mailboxes_[i]->pending_.exchange(nodes[i].release(), std::memory_order_acq_rel));
    }
}

bool rule_publisher::start(std::string& error) {
    inotify_fd_ = ::inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (inotify_fd_ < 0) {
        error = std::string("inotify_init1: ") + std::strerror(errno);
        return false;
    }
    const std::string dir = std::filesystem::path(direct_file_.path()).parent_path().string();
    watch_wd_ = ::inotify_add_watch(inotify_fd_, dir.c_str(), IN_CLOSE_WRITE | IN_MODIFY | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_MOVED_FROM);
    if (watch_wd_ < 0) {
        error = "inotify_add_watch(" + dir + "): " + std::strerror(errno);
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

void rule_publisher::drain_inotify_events(std::vector<char>& buf, const std::string& direct_name, const std::string& proxy_name) {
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
        bool hit_direct = false;
        bool hit_proxy = false;
        ssize_t offset = 0;
        while (offset < len) {
            struct inotify_event ev{};
            std::memcpy(&ev, buf.data() + offset, sizeof(ev));
            if (ev.len > 0) {
                const char* raw_name = buf.data() + offset + sizeof(ev);
                const std::string_view name(raw_name, ::strnlen(raw_name, ev.len));
                if (name == direct_name) {
                    hit_direct = true;
                }
                if (name == proxy_name) {
                    hit_proxy = true;
                }
            }
            offset += static_cast<ssize_t>(sizeof(ev) + ev.len);
        }
        if (hit_direct || hit_proxy) {
            schedule_reload(hit_direct, hit_proxy);
        }
    }
}

asio::awaitable<void> rule_publisher::watch_loop() {
    const std::string direct_name = std::filesystem::path(direct_file_.path()).filename().string();
    const std::string proxy_name = std::filesystem::path(proxy_file_.path()).filename().string();

    std::vector<char> buf(4096);
    while (!stopped_) {
        std::error_code ec;
        co_await desc_->async_wait(asio::posix::stream_descriptor::wait_read, asio::redirect_error(asio::use_awaitable, ec));
        if (ec || stopped_) {
            break;
        }
        drain_inotify_events(buf, direct_name, proxy_name);
    }
    co_return;
}

void rule_publisher::schedule_reload(bool direct, bool proxy) {
    pending_direct_ = pending_direct_ || direct;
    pending_proxy_ = pending_proxy_ || proxy;
    debounce_timer_.expires_after(reload_debounce);
    debounce_timer_.async_wait([this](const std::error_code& ec) {
        if (!ec && !stopped_) {
            perform_reload();
        }
    });
}

void rule_publisher::perform_reload() {
    const bool do_direct = pending_direct_;
    const bool do_proxy = pending_proxy_;
    pending_direct_ = false;
    pending_proxy_ = false;

    bool changed = false;
    if (do_direct) {
        std::shared_ptr<const domain_matcher> next_matcher;
        rule_stats stats{};
        std::size_t accepted = 0;
        bool unchanged = false;
        std::string err;
        if (!direct_file_.reload(next_matcher, stats, accepted, unchanged, err)) {
            log_.warn("rule file reload rejected file=%s err=%s", direct_file_.path().c_str(), err.c_str());
        } else if (next_matcher) {
            current_direct_ = std::move(next_matcher);
            changed = true;
            if (!unchanged) {
                log_.info("rule file reloaded file=%s accepted=%zu rejected=%zu", direct_file_.path().c_str(), accepted, stats.rejected_);
            }
        }
    }
    if (do_proxy) {
        std::shared_ptr<const domain_matcher> next_matcher;
        rule_stats stats{};
        std::size_t accepted = 0;
        bool unchanged = false;
        std::string err;
        if (!proxy_file_.reload(next_matcher, stats, accepted, unchanged, err)) {
            log_.warn("rule file reload rejected file=%s err=%s", proxy_file_.path().c_str(), err.c_str());
        } else if (next_matcher) {
            current_proxy_ = std::move(next_matcher);
            changed = true;
            if (!unchanged) {
                log_.info("rule file reloaded file=%s accepted=%zu rejected=%zu", proxy_file_.path().c_str(), accepted, stats.rejected_);
            }
        }
    }
    if (changed) {
        auto snap = std::make_shared<rule_snapshot>();
        snap->direct_domains_ = current_direct_;
        snap->proxy_domains_ = current_proxy_;
        publish(std::move(snap));
    }
}

}  // namespace veladns
