#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace veladns {

struct hosts_stats final {
    std::size_t meaningful_{0};
    std::size_t accepted_{0};
    std::size_t rejected_{0};
};

// Immutable static hosts & reverse PTR table compiled from /data/hosts.txt.
class hosts_matcher final {
public:
    struct entry final {
        std::vector<std::array<std::uint8_t, 4>> ipv4_{};
        std::vector<std::array<std::uint8_t, 16>> ipv6_{};
    };

    void load_text(std::string_view raw, hosts_stats& out_stats, std::string& out_canonical);

    [[nodiscard]] const entry* find_host(std::string_view normalized_qname) const noexcept;
    [[nodiscard]] const std::vector<std::string>* find_ptr(std::string_view normalized_ptr_qname) const noexcept;

    [[nodiscard]] std::size_t host_count() const noexcept {
        return hosts_.size();
    }
    [[nodiscard]] std::size_t ptr_count() const noexcept {
        return ptrs_.size();
    }

private:
    struct transparent_hash final {
        using is_transparent = void;

        std::size_t operator()(std::string_view sv) const noexcept {
            return std::hash<std::string_view>{}(sv);
        }

        std::size_t operator()(const std::string& s) const noexcept {
            return std::hash<std::string_view>{}(s);
        }
    };

    std::unordered_map<std::string, entry, transparent_hash, std::equal_to<>> hosts_{};
    std::unordered_map<std::string, std::vector<std::string>, transparent_hash, std::equal_to<>> ptrs_{};
};

// Non-destructive watcher/loader for /data/hosts.txt (never mutates user file on disk).
class managed_hosts_file final {
public:
    explicit managed_hosts_file(std::string path);

    [[nodiscard]] bool reload(
        std::shared_ptr<const hosts_matcher>& out_matcher,
        hosts_stats& out_stats,
        bool& out_unchanged,
        std::string& out_warning,
        std::string& error,
        std::string_view initial_defaults_dir = {});

    [[nodiscard]] const std::string& path() const noexcept {
        return path_;
    }

private:
    std::string path_{};
    std::string last_canonical_{};
    bool loaded_{false};
};

}  // namespace veladns
