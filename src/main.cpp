#include <csignal>
#include <cstdio>
#include <filesystem>
#include <memory>
#include <string>

#include <asio.hpp>
#include <curl/curl.h>

#include "cidr_set.hpp"
#include "config.hpp"
#include "dns_router.hpp"
#include "dns_server.hpp"
#include "domain_rules.hpp"
#include "healthcheck.hpp"
#include "logger.hpp"
#include "metrics.hpp"
#include "rule_publisher.hpp"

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

    auto bundled_proxy = std::make_shared<veladns::domain_matcher>();
    const std::string bundled_proxy_path = (std::filesystem::path(cfg.bundled_rules_dir_) / "proxy.txt").string();
    if (std::filesystem::exists(bundled_proxy_path)) {
        if (!bundled_proxy->load_bundled_file(bundled_proxy_path, err)) {
            log.error("failed to load bundled proxy rules (%s): %s", bundled_proxy_path.c_str(), err.c_str());
            return 1;
        }
    }

    auto private_domains = veladns::build_private_domains_matcher();
    veladns::metrics_registry metrics(cfg.auto_enabled_);

    // Single-threaded Asio reactor on the main thread: drives DNS UDP/TCP, HTTP admin,
    // DoH bridge, libunbound async callbacks, inotify rule hot-reload, and signals.
    asio::io_context io(ASIO_CONCURRENCY_HINT_UNSAFE_IO);

    veladns::rule_publisher rules_pub(
        io,
        (std::filesystem::path(cfg.data_dir_) / "direct.txt").string(),
        (std::filesystem::path(cfg.data_dir_) / "proxy.txt").string(),
        log);

    std::shared_ptr<const veladns::rule_snapshot> initial_rules;
    if (!rules_pub.load_initial(initial_rules, err)) {
        log.error("failed to load initial domain rules: %s", err.c_str());
        return 1;
    }

    veladns::dns_router router(
        io,
        cfg,
        cn_cidrs,
        private_domains,
        bundled_proxy,
        initial_rules,
        metrics,
        log);

    if (!router.init(err)) {
        log.error("router init failed: %s", err.c_str());
        return 1;
    }

    veladns::dns_server server(io, cfg, router, metrics, log);
    if (!server.bind(err)) {
        log.error("server bind failed: %s", err.c_str());
        router.stop();
        return 1;
    }

    rules_pub.set_on_update([&router](std::shared_ptr<const veladns::rule_snapshot> snap) {
        router.update_rules(std::move(snap));
    });

    server.serve();

    if (!rules_pub.start(err)) {
        log.warn("rule watcher could not start (%s); serving initial rules without hot-reload", err.c_str());
    }

    if (cfg.auto_enabled_) {
        log.info(
            "VelaDNS %s started (mode=auto-forward %s:%u, ports=%u/%u/%u, cn_cidrs=%zu)",
            VELADNS_VERSION_STR,
            cfg.auto_host_.c_str(),
            static_cast<unsigned>(cfg.auto_port_),
            static_cast<unsigned>(server.bound_main_port()),
            static_cast<unsigned>(server.bound_secure_port()),
            static_cast<unsigned>(server.bound_metrics_port()),
            cn_cidrs->size());
    } else {
        log.info(
            "VelaDNS %s started (mode=secure-real-ip, ports=%u/%u/%u, cn_cidrs=%zu)",
            VELADNS_VERSION_STR,
            static_cast<unsigned>(server.bound_main_port()),
            static_cast<unsigned>(server.bound_secure_port()),
            static_cast<unsigned>(server.bound_metrics_port()),
            cn_cidrs->size());
    }

    // First signal restores default OS disposition so a repeated signal is never swallowed.
    asio::signal_set signals(io, SIGINT, SIGTERM);
    signals.async_wait([&](const std::error_code& ec, int signo) {
        if (!ec) {
            std::error_code ignored;
            signals.clear(ignored);
            log.info("received signal %d; shutting down", signo);
            rules_pub.stop();
            server.stop();
        }
    });

    io.run();
    rules_pub.stop();
    server.stop();
    log.info("VelaDNS stopped cleanly");
    return 0;
}
