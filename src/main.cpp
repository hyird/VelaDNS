#include <csignal>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>

#include <asio.hpp>
#include <curl/curl.h>

#include "cidr_set.hpp"
#include "config.hpp"
#include "domain_rules.hpp"
#include "healthcheck.hpp"
#include "logger.hpp"
#include "metrics.hpp"
#include "rule_publisher.hpp"
#include "worker.hpp"

#ifndef VELADNS_VERSION_STR
#define VELADNS_VERSION_STR "dev"
#endif

namespace {

class curl_global_guard final {
public:
    curl_global_guard() {
        curl_global_init(CURL_GLOBAL_ALL);
    }
    ~curl_global_guard() {
        curl_global_cleanup();
    }
    curl_global_guard(const curl_global_guard&) = delete;
    curl_global_guard& operator=(const curl_global_guard&) = delete;
};

}  // namespace

int main(int argc, char** argv) {
    if (argc == 2) {
        const std::string arg(argv[1]);
        if (arg == "version" || arg == "--version" || arg == "-v") {
            std::printf("%s\n", VELADNS_VERSION_STR);
            return 0;
        }
        if (arg == "healthcheck") {
            veladns::config cfg;
            std::string err;
            if (!veladns::load_config_from_env(cfg, err)) {
                std::fprintf(stderr, "veladns healthcheck config error: %s\n", err.c_str());
                return 1;
            }
            const int rc = veladns::run_healthcheck(cfg.metrics_port_, cfg.secure_port_, err);
            if (rc != 0) {
                std::fprintf(stderr, "veladns healthcheck failed: %s\n", err.c_str());
            }
            return rc;
        }
    }
    if (argc != 1) {
        std::fprintf(stderr, "usage: veladns [version|healthcheck]\n");
        return 2;
    }

    std::signal(SIGPIPE, SIG_IGN);
    const curl_global_guard curl_guard;

    veladns::config cfg;
    std::string err;
    if (!veladns::load_config_from_env(cfg, err)) {
        std::fprintf(stderr, "[VelaDNS] ERROR configuration error: %s\n", err.c_str());
        return 1;
    }

    veladns::logger log(cfg.level_);
    if (!veladns::prepare_data_files(cfg, err)) {
        log.error("failed to prepare data files: %s", err.c_str());
        return 1;
    }

    auto cn_cidrs = std::make_shared<veladns::cidr_set>();
    const std::string cncidr_path = (std::filesystem::path(cfg.bundled_rules_dir_) / "cncidr.txt").string();
    if (!cn_cidrs->load_file(cncidr_path, err)) {
        log.error("failed to load CN CIDR set (%s): %s", cncidr_path.c_str(), err.c_str());
        return 1;
    }

    auto private_domains = veladns::build_private_domains_matcher();
    const std::size_t worker_count = static_cast<std::size_t>(cfg.workers_);
    veladns::metrics_registry metrics(worker_count, cfg.auto_enabled_);

    // Coordinator io_context runs on main thread: handles shutdown signals and background
    // /data inotify rule sanitization & atomic mailbox publication (off all worker threads).
    asio::io_context coord_io(asio::config_from_concurrency_hint(ASIO_CONCURRENCY_HINT_UNSAFE_IO));

    std::vector<std::string> proxy_includes;
    const std::string bundled_proxy = (std::filesystem::path(cfg.bundled_rules_dir_) / "proxy.txt").string();
    if (std::filesystem::exists(bundled_proxy)) {
        proxy_includes.push_back(bundled_proxy);
    }

    veladns::rule_publisher rules_pub(
        coord_io,
        (std::filesystem::path(cfg.data_dir_) / "direct.txt").string(),
        (std::filesystem::path(cfg.data_dir_) / "proxy.txt").string(),
        std::move(proxy_includes),
        worker_count,
        log);

    std::shared_ptr<const veladns::rule_snapshot> initial_rules;
    if (!rules_pub.load_initial(initial_rules, err)) {
        log.error("failed to load initial domain rules: %s", err.c_str());
        return 1;
    }

    std::vector<std::unique_ptr<veladns::dns_worker>> workers;
    workers.reserve(worker_count);
    veladns::worker_group group;
    for (std::size_t i = 0; i < worker_count; ++i) {
        auto w = std::make_unique<veladns::dns_worker>(
            cfg,
            cn_cidrs,
            private_domains,
            initial_rules,
            rules_pub.mailbox(i),
            metrics.worker(i),
            metrics,
            log);
        group.add(*w);
        workers.push_back(std::move(w));
    }

    try {
        // Two-phase startup: all homogeneous workers pass ready barrier before any opens admission.
        if (!group.start()) {
            log.error("worker group aborted during startup");
            group.join();
            return 1;
        }
        if (!group.serve()) {
            log.error("worker group aborted during serve activation");
            group.join();
            return 1;
        }
    } catch (const std::exception& ex) {
        log.error("startup failed: %s", ex.what());
        group.join();
        return 1;
    }

    if (!rules_pub.start(err)) {
        log.warn("rule watcher could not start (%s); serving initial rules without hot-reload", err.c_str());
    }

    if (cfg.auto_enabled_) {
        log.info(
            "VelaDNS %s started (workers=%zu, mode=auto-forward %s:%u, ports=%u/%u/%u, cn_cidrs=%zu)",
            VELADNS_VERSION_STR,
            worker_count,
            cfg.auto_host_.c_str(),
            static_cast<unsigned>(cfg.auto_port_),
            static_cast<unsigned>(cfg.main_port_),
            static_cast<unsigned>(cfg.secure_port_),
            static_cast<unsigned>(cfg.metrics_port_),
            cn_cidrs->size());
    } else {
        log.info(
            "VelaDNS %s started (workers=%zu, mode=secure-real-ip, ports=%u/%u/%u, cn_cidrs=%zu)",
            VELADNS_VERSION_STR,
            worker_count,
            static_cast<unsigned>(cfg.main_port_),
            static_cast<unsigned>(cfg.secure_port_),
            static_cast<unsigned>(cfg.metrics_port_),
            cn_cidrs->size());
    }

    // First signal restores default OS disposition so a repeated signal is never swallowed.
    asio::signal_set signals(coord_io, SIGINT, SIGTERM);
    signals.async_wait([&](const std::error_code& ec, int signo) {
        if (!ec) {
            std::error_code ignored;
            signals.clear(ignored);
            log.info("received signal %d; shutting down", signo);
            rules_pub.stop();
            group.request_stop();
        }
    });

    coord_io.run();
    rules_pub.stop();
    group.join();
    log.info("VelaDNS stopped cleanly");
    return 0;
}
