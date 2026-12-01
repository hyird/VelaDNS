#pragma once

#include <cstdint>
#include <string>

namespace veladns {

enum class log_level : std::uint8_t { debug = 0,
    info = 1,
    warn = 2,
    error = 3 };

struct config final {
    std::string auto_forward_raw_{"no"};
    bool auto_enabled_{false};
    std::string auto_host_{};
    std::uint16_t auto_port_{53};

    log_level level_{log_level::warn};
    int unbound_verbosity_{0};

    int workers_{1};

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
[[nodiscard]] bool parse_log_level(const std::string& raw, log_level& out) noexcept;
[[nodiscard]] const char* log_level_name(log_level level) noexcept;
[[nodiscard]] bool load_config_from_env(config& out, std::string& error);
[[nodiscard]] bool prepare_data_files(const config& cfg, std::string& error);
[[nodiscard]] std::string resolve_trust_anchor_path(const config& cfg);

}  // namespace veladns
