#pragma once

#include <cstddef>
#include <functional>
#include <memory>
#include <regex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace veladns {

struct rule_stats final {
    std::size_t meaningful_{0};
    std::size_t rejected_{0};
};

// Immutable domain matcher (zero-allocation heterogeneous full hash set + reverse-label trie + keyword + regexp).
// Safe for lock-free concurrent reads across all homogeneous Share-Nothing workers.
class domain_matcher final {
public:
    [[nodiscard]] bool add_rule(std::string_view normalized_rule, std::string& error);
    [[nodiscard]] bool load_bundled_file(const std::string& path, std::string& error);

    [[nodiscard]] bool match(std::string_view normalized_qname) const;
    [[nodiscard]] bool empty() const noexcept;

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

    struct trie_node final {
        bool terminal_{false};
        std::unordered_map<std::string, std::unique_ptr<trie_node>, transparent_hash, std::equal_to<>> children_{};
    };

    void insert_domain(std::string_view domain);
    [[nodiscard]] bool match_domain_trie(std::string_view domain) const noexcept;

    std::unordered_set<std::string, transparent_hash, std::equal_to<>> full_matches_{};
    trie_node domain_root_{};
    std::vector<std::string> keywords_{};
    std::vector<std::regex> regexps_{};
};

[[nodiscard]] bool normalize_rule(std::string_view line, std::string& out_rule, std::string& error);
[[nodiscard]] bool normalize_domain_pattern(std::string_view raw, std::string& out_domain, std::string& error);
[[nodiscard]] bool sanitize_rules(std::string_view raw, std::vector<std::string>& out_rules, std::string& out_cleaned, rule_stats& out_stats, std::string& error);
[[nodiscard]] bool write_file_atomic(const std::string& path, std::string_view data, std::string& error);

// Manages one operator-editable rule file (plus read-only bundled includes) and builds immutable matchers.
class managed_rule_file final {
public:
    managed_rule_file(std::string path, std::vector<std::string> includes);

    [[nodiscard]] bool reload(std::shared_ptr<const domain_matcher>& out_matcher, rule_stats& out_stats, std::size_t& out_accepted, bool& out_unchanged, std::string& error);

    [[nodiscard]] const std::string& path() const noexcept {
        return path_;
    }

private:
    [[nodiscard]] bool restore_or_clear(const std::string& cause, std::shared_ptr<const domain_matcher>& out_matcher, std::string& error);
    [[nodiscard]] std::shared_ptr<const domain_matcher> build_matcher(const std::vector<std::string>& rules, std::string& error) const;

    std::string path_{};
    std::vector<std::string> includes_{};
    std::string last_good_{};
    bool loaded_{false};
};

struct rule_snapshot final {
    std::shared_ptr<const domain_matcher> direct_domains_{};
    std::shared_ptr<const domain_matcher> proxy_domains_{};
};

[[nodiscard]] std::shared_ptr<const domain_matcher> build_private_domains_matcher();

}  // namespace veladns
