#include "config.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <system_error>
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

bool parse_bool_flag(const std::string& raw, bool& out) noexcept {
    if (raw == "yes") {
        out = true;
        return true;
    }
    if (raw == "no") {
        out = false;
        return true;
    }
    return false;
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

bool parse_ipv6_mode(const std::string& raw, ipv6_mode& out) noexcept {
    if (raw == "no") {
        out = ipv6_mode::no;
        return true;
    }
    if (raw == "yes") {
        out = ipv6_mode::yes;
        return true;
    }
    if (raw == "only6") {
        out = ipv6_mode::only6;
        return true;
    }
    if (raw == "yes_only6") {
        out = ipv6_mode::yes_only6;
        return true;
    }
    if (raw == "raw") {
        out = ipv6_mode::raw;
        return true;
    }
    return false;
}

bool parse_shuffle_mode(const std::string& raw, shuffle_mode& out) noexcept {
    if (raw == "no") {
        out = shuffle_mode::no;
        return true;
    }
    if (raw == "yes") {
        out = shuffle_mode::yes;
        return true;
    }
    if (raw == "lite") {
        out = shuffle_mode::lite;
        return true;
    }
    return false;
}

const char* ipv6_mode_name(ipv6_mode mode) noexcept {
    switch (mode) {
        case ipv6_mode::no:
            return "no";
        case ipv6_mode::yes:
            return "yes";
        case ipv6_mode::only6:
            return "only6";
        case ipv6_mode::yes_only6:
            return "yes_only6";
        case ipv6_mode::raw:
            return "raw";
    }
    return "unknown";
}

const char* shuffle_mode_name(shuffle_mode mode) noexcept {
    switch (mode) {
        case shuffle_mode::no:
            return "no";
        case shuffle_mode::yes:
            return "yes";
        case shuffle_mode::lite:
            return "lite";
    }
    return "unknown";
}

bool load_config_from_env(config& out, std::string& error) {
    config cfg;
    cfg.auto_forward_raw_ = env_or("AUTO_FORWARD", "no");
    const std::string af_check_str = env_or("AUTO_FORWARD_CHECK", "yes");
    if (!parse_bool_flag(af_check_str, cfg.auto_forward_check_)) {
        error = "AUTO_FORWARD_CHECK must be yes or no";
        return false;
    }
    const std::string cn_fallback_str = env_or("CN_FALLBACK", "yes");
    if (!parse_bool_flag(cn_fallback_str, cfg.cn_fallback_)) {
        error = "CN_FALLBACK must be yes or no";
        return false;
    }
    const std::string ipv6_str = env_or("IPV6", "yes_only6");
    if (!parse_ipv6_mode(ipv6_str, cfg.ipv6_)) {
        error = "IPV6 must be no, yes, only6, yes_only6, or raw";
        return false;
    }
    const std::string shuffle_str = env_or("SHUFFLE", "no");
    if (!parse_shuffle_mode(shuffle_str, cfg.shuffle_)) {
        error = "SHUFFLE must be no, yes, or lite";
        return false;
    }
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

    for (const char* name : {"hosts.txt", "direct.txt", "realip.txt", "proxy.txt"}) {
        const fs::path target = fs::path(cfg.data_dir_) / name;
        if (fs::exists(target, ec)) {
            continue;
        }
        if (ec) {
            error = "check " + target.string() + ": " + ec.message();
            return false;
        }

        const fs::path src = fs::path(cfg.defaults_dir_) / name;
        fs::copy_file(src, target, fs::copy_options::none, ec);
        if (ec == std::errc::no_such_file_or_directory) {
            // Never truncate an operator file created between the existence check and seeding.
            if (auto* file = std::fopen(target.c_str(), "wbx")) {
                if (std::fclose(file) != 0) {
                    error = "close " + target.string() + ": " + std::generic_category().message(errno);
                    return false;
                }
                continue;
            }
            ec = std::error_code(errno, std::generic_category());
        }
        if (!ec) {
            continue;
        }

        // Only fall back for an absent destination, not a failed partial copy.
        // Initial loading will read the default in place and report any read failure.
        std::error_code check_ec;
        const bool exists = fs::exists(target, check_ec);
        if (exists && ec == std::errc::file_exists) {
            continue;
        }
        if (!exists && !check_ec && (ec == std::errc::read_only_file_system || ec == std::errc::permission_denied || ec == std::errc::operation_not_permitted)) {
            continue;
        }
        error = "seed " + target.string() + ": " + ec.message();
        return false;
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
