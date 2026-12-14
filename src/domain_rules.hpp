#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <regex>
#include <string>
#include <string_view>
#include <vector>

#include "hosts_matcher.hpp"

namespace veladns {

enum class rule_file_status { ok,
    missing,
    failed };

// Only initial loads may use a default for a missing file.
[[nodiscard]] rule_file_status read_managed_file(const std::string& path, std::string_view initial_defaults_dir, std::string& raw, std::string& error);

struct rule_stats final {
    std::size_t meaningful_{0};
    std::size_t rejected_{0};
};

// Reverse-label trie for exact/suffix rules, followed by keywords and ECMAScript regexps.
class domain_matcher final {
public:
    [[nodiscard]] bool add_rule(std::string_view normalized_rule, std::string& error);
    [[nodiscard]] bool load_bundled_file(const std::string& path, std::string& error);
    void finalize() noexcept;

    [[nodiscard]] bool match(std::string_view normalized_qname) const;

private:
    // Each occupied slot is a label boundary. All new nodes on a path share one name in the arena.
    struct trie_node final {
        std::size_t offset_{};
        std::uint32_t hash_{};
        std::uint8_t length_{};  // Normalized DNS names are 1..253 bytes; zero marks a vacant slot.
        bool full_{};
        bool suffix_{};
        bool children_{};
    };

    struct regexp_filter final {
        static constexpr std::size_t width = 5;
        static constexpr std::size_t batch_size = 64;
        using row = std::array<std::uint64_t, width>;
        std::array<row, 256> masks_{};

        void add(std::string_view pattern, std::size_t bit);
        [[nodiscard]] std::uint64_t candidates(std::string_view name) const noexcept;
    };

    void grow_trie();
    [[nodiscard]] std::size_t find_node(std::string_view suffix, std::uint32_t hash) const noexcept;
    void insert_domain(std::string_view domain, bool full);
    [[nodiscard]] bool match_domain_trie(std::string_view domain) const noexcept;

    std::string names_{};
    std::vector<trie_node> nodes_{};
    std::size_t used_{};
    std::vector<std::string> keywords_{};
    std::vector<std::regex> regexps_{};
    std::vector<regexp_filter> filters_{};
};

[[nodiscard]] bool normalize_rule(std::string_view line, std::string& out_rule, std::string& error);
[[nodiscard]] bool normalize_domain_pattern(std::string_view raw, std::string& out_domain, std::string& error);
void sanitize_rules(std::string_view raw, std::string& out_cleaned, rule_stats& out_stats);

// Non-destructive watcher/loader for one operator-editable rule file (independent of read-only bundled rules).
// Short-circuits before matcher compilation when sanitized content is unchanged and never mutates the file on disk.
class managed_rule_file final {
public:
    explicit managed_rule_file(std::string path);

    [[nodiscard]] bool reload(
        std::shared_ptr<const domain_matcher>& out_matcher,
        rule_stats& out_stats,
        std::size_t& out_accepted,
        bool& out_unchanged,
        std::string& out_warning,
        std::string& error,
        std::string_view initial_defaults_dir = {});

    [[nodiscard]] const std::string& path() const noexcept {
        return path_;
    }

private:
    [[nodiscard]] static std::shared_ptr<const domain_matcher> build_matcher(std::string_view canonical, std::string& error);

    std::string path_{};
    std::string last_canonical_{};
    bool loaded_{false};
};

struct rule_snapshot final {
    std::shared_ptr<const hosts_matcher> hosts_{};
    std::shared_ptr<const domain_matcher> direct_domains_{};
    std::shared_ptr<const domain_matcher> realip_domains_{};
    std::shared_ptr<const domain_matcher> user_proxy_domains_{};
};

[[nodiscard]] domain_matcher build_private_domains_matcher();

}  // namespace veladns
