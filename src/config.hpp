#pragma once

#include <cstdint>
#include <string>

namespace veladns {

enum class log_level : std::uint8_t { debug = 0,
    info = 1,
    warn = 2,
    error = 3 };

enum class ipv6_mode : std::uint8_t {
    no = 0,
    yes = 1,
    only6 = 2,
    yes_only6 = 3,
    raw = 4,
};

enum class shuffle_mode : std::uint8_t {
    no = 0,
    yes = 1,
    lite = 2,
};

struct config final {
    std::string auto_forward_raw_{"no"};
    bool auto_enabled_{false};
    std::string auto_host_{};
    std::uint16_t auto_port_{53};
    bool auto_forward_check_{true};
    bool cn_fallback_{true};

    ipv6_mode ipv6_{ipv6_mode::yes_only6};
    shuffle_mode shuffle_{shuffle_mode::no};
    log_level level_{log_level::warn};
    int unbound_verbosity_{0};

    std::string data_dir_{"/data"};
    std::string defaults_dir_{"/etc/veladns/defaults"};
    std::string bundled_rules_dir_{"/usr/share/veladns/rules"};
    std::string trust_anchor_file_{};

    std::uint16_t main_port_{53};
    std::uint16_t secure_port_{5304};
    std::uint16_t metrics_port_{5308};
    std::string listen_addr_{"0.0.0.0"};
};

[[nodiscard]] bool parse_forward_endpoint(const std::string& raw, std::string& host, std::uint16_t& port, std::string& error);
[[nodiscard]] bool parse_bool_flag(const std::string& raw, bool& out) noexcept;
[[nodiscard]] bool parse_log_level(const std::string& raw, log_level& out) noexcept;
[[nodiscard]] bool parse_ipv6_mode(const std::string& raw, ipv6_mode& out) noexcept;
[[nodiscard]] bool parse_shuffle_mode(const std::string& raw, shuffle_mode& out) noexcept;
[[nodiscard]] const char* ipv6_mode_name(ipv6_mode mode) noexcept;
[[nodiscard]] const char* shuffle_mode_name(shuffle_mode mode) noexcept;
[[nodiscard]] bool load_config_from_env(config& out, std::string& error);
[[nodiscard]] bool prepare_data_files(const config& cfg, std::string& error);
[[nodiscard]] std::string resolve_trust_anchor_path(const config& cfg);

}  // namespace veladns
