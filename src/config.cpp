#include "config.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <thread>
#include <utility>

namespace veladns {

namespace {

std::string env_or(const char* name, const char* fallback) {
    if (const char* v = std::getenv(name); v != nullptr && v[0] != '\0') {
        return std::string(v);
    }
    return std::string(fallback);
}

bool is_safe_host(const std::string& host) noexcept {
    if (host.empty()) {
        return false;
    }
    for (unsigned char ch : host) {
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-')) {
            return false;
        }
    }
    return true;
}

int default_worker_count() noexcept {
    const unsigned hw = std::thread::hardware_concurrency();
    if (hw == 0) {
        return 1;
    }
    return static_cast<int>(std::clamp(hw, 1u, 4u));
}

bool parse_strict_port(const std::string& text, std::uint16_t& out, const char* label, std::string& error) {
    if (text.empty()) {
        error = std::string(label) + " must be an integer";
        return false;
    }
    for (unsigned char ch : text) {
        if (!std::isdigit(ch)) {
            error = std::string(label) + " must be an integer";
            return false;
        }
    }
    long parsed = 0;
    try {
        parsed = std::stol(text);
    } catch (...) {
        error = std::string(label) + " must be an integer";
        return false;
    }
    if (parsed < 1 || parsed > 65535) {
        error = std::string(label) + " must be between 1 and 65535";
        return false;
    }
    out = static_cast<std::uint16_t>(parsed);
    return true;
}

}  // namespace

bool parse_forward_endpoint(const std::string& raw, std::string& host, std::uint16_t& port, std::string& error) {
    const auto colon_count = std::count(raw.begin(), raw.end(), ':');
    std::string port_str = "53";
    if (colon_count == 0) {
        host = raw;
    } else if (colon_count == 1) {
        const auto pos = raw.find(':');
        host = raw.substr(0, pos);
        port_str = raw.substr(pos + 1);
    } else {
        error = "AUTO_FORWARD supports hostname or IPv4 host[:port]";
        return false;
    }

    if (host.empty()) {
        error = "AUTO_FORWARD host must not be empty";
        return false;
    }
    if (!is_safe_host(host)) {
        error = "AUTO_FORWARD host contains invalid characters";
        return false;
    }
    return parse_strict_port(port_str, port, "AUTO_FORWARD port", error);
}

bool parse_log_level(const std::string& raw, log_level& out) noexcept {
    if (raw == "debug") {
        out = log_level::debug;
        return true;
    }
    if (raw == "info") {
        out = log_level::info;
        return true;
    }
    if (raw == "warn") {
        out = log_level::warn;
        return true;
    }
    if (raw == "error") {
        out = log_level::error;
        return true;
    }
    return false;
}

const char* log_level_name(log_level level) noexcept {
    switch (level) {
        case log_level::debug:
            return "debug";
        case log_level::info:
            return "info";
        case log_level::warn:
            return "warn";
        case log_level::error:
            return "error";
    }
    return "warn";
}

bool load_config_from_env(config& out, std::string& error) {
    config cfg;
    cfg.auto_forward_raw_ = env_or("AUTO_FORWARD", "no");
    const std::string level_str = env_or("LOG_LEVEL", "warn");
    if (!parse_log_level(level_str, cfg.level_)) {
        error = "LOG_LEVEL must be debug, info, warn, or error";
        return false;
    }

    switch (cfg.level_) {
        case log_level::debug:
            cfg.unbound_verbosity_ = 2;
            break;
        case log_level::info:
            cfg.unbound_verbosity_ = 1;
            break;
        case log_level::warn:
        case log_level::error:
            cfg.unbound_verbosity_ = 0;
            break;
    }

    if (cfg.auto_forward_raw_ != "no") {
        if (!parse_forward_endpoint(cfg.auto_forward_raw_, cfg.auto_host_, cfg.auto_port_, error)) {
            return false;
        }
        cfg.auto_enabled_ = true;
    }

    cfg.workers_ = default_worker_count();
    if (const char* w = std::getenv("VELADNS_WORKERS"); w != nullptr && w[0] != '\0') {
        const std::string w_str(w);
        for (unsigned char ch : w_str) {
            if (!std::isdigit(ch)) {
                error = "VELADNS_WORKERS must be an integer";
                return false;
            }
        }
        try {
            const int parsed = std::stoi(w_str);
            if (parsed < 1 || parsed > 32) {
                error = "VELADNS_WORKERS must be between 1 and 32";
                return false;
            }
            cfg.workers_ = parsed;
        } catch (...) {
            error = "VELADNS_WORKERS must be an integer";
            return false;
        }
    }

    cfg.data_dir_ = env_or("VELADNS_DATA_DIR", "/data");
    cfg.defaults_dir_ = env_or("VELADNS_DEFAULTS_DIR", "/etc/veladns/defaults");
    cfg.bundled_rules_dir_ = env_or("VELADNS_RULES_DIR", "/usr/share/veladns/rules");
    cfg.trust_anchor_file_ = env_or("VELADNS_TRUST_ANCHOR", "");
    cfg.listen_addr_ = env_or("VELADNS_LISTEN_ADDR", "0.0.0.0");

    auto parse_opt_port = [&](const char* env_name, std::uint16_t& target) -> bool {
        const char* v = std::getenv(env_name);
        if (v == nullptr || v[0] == '\0') {
            return true;
        }
        return parse_strict_port(std::string(v), target, env_name, error);
    };

    if (!parse_opt_port("VELADNS_MAIN_PORT", cfg.main_port_) ||
        !parse_opt_port("VELADNS_SECURE_PORT", cfg.secure_port_) ||
        !parse_opt_port("VELADNS_METRICS_PORT", cfg.metrics_port_)) {
        return false;
    }

    out = std::move(cfg);
    return true;
}

bool prepare_data_files(const config& cfg, std::string& error) {
    namespace fs = std::filesystem;
    std::error_code ec;
    fs::create_directories(cfg.data_dir_, ec);
    if (ec) {
        error = "create data dir: " + ec.message();
        return false;
    }

    for (const char* name : {"direct.txt", "proxy.txt"}) {
        const fs::path target = fs::path(cfg.data_dir_) / name;
        if (fs::exists(target, ec)) {
            continue;
        }
        const fs::path src = fs::path(cfg.defaults_dir_) / name;
        if (fs::exists(src, ec)) {
            fs::copy_file(src, target, fs::copy_options::none, ec);
            if (ec) {
                error = std::string("copy default ") + name + ": " + ec.message();
                return false;
            }
        } else {
            std::ofstream ofs(target, std::ios::binary);
            if (!ofs) {
                error = std::string("create empty ") + name;
                return false;
            }
        }
    }
    return true;
}

std::string resolve_trust_anchor_path(const config& cfg) {
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!cfg.trust_anchor_file_.empty() && fs::exists(cfg.trust_anchor_file_, ec)) {
        return cfg.trust_anchor_file_;
    }
    for (const char* candidate : {
             "/usr/share/dnssec-root/trusted-key.key",
             "/etc/trusted-key.key",
             "/usr/share/dns/root.key",
             "/var/lib/unbound/root.key",
         }) {
        if (fs::exists(candidate, ec)) {
            return candidate;
        }
    }
    return {};
}

}  // namespace veladns
