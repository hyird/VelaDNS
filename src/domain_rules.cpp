#include "domain_rules.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <utility>

namespace veladns {

namespace {

constexpr std::size_t max_rule_file_bytes = 1u << 20;  // 1 MiB
constexpr std::size_t max_regexp_rule_bytes = 4096;

std::string_view trim_sv(std::string_view s) noexcept {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
    }
    return s;
}

std::size_t inline_comment_index(std::string_view line) noexcept {
    for (std::size_t i = 1; i < line.size(); ++i) {
        if (line[i] == '#' && (line[i - 1] == ' ' || line[i - 1] == '\t')) {
            return i;
        }
    }
    return std::string_view::npos;
}

bool is_ip_literal(const std::string& s) noexcept {
    struct in_addr a4{};
    if (::inet_pton(AF_INET, s.c_str(), &a4) == 1) {
        return true;
    }
    struct in6_addr a6{};
    if (::inet_pton(AF_INET6, s.c_str(), &a6) == 1) {
        return true;
    }
    return false;
}

bool is_valid_utf8(std::string_view s) noexcept {
    std::size_t i = 0;
    while (i < s.size()) {
        const auto c = static_cast<unsigned char>(s[i]);
        if (c < 0x80) {
            ++i;
            continue;
        }
        std::size_t need = 0;
        if ((c & 0xE0u) == 0xC0u) {
            if (c < 0xC2u) {
                return false;
            }
            need = 1;
        } else if ((c & 0xF0u) == 0xE0u) {
            need = 2;
        } else if ((c & 0xF8u) == 0xF0u) {
            if (c > 0xF4u) {
                return false;
            }
            need = 3;
        } else {
            return false;
        }
        if (i + need >= s.size()) {
            return false;
        }
        for (std::size_t k = 1; k <= need; ++k) {
            if ((static_cast<unsigned char>(s[i + k]) & 0xC0u) != 0x80u) {
                return false;
            }
        }
        i += need + 1;
    }
    return true;
}

}  // namespace

domain_matcher::domain_matcher() {
    trie_nodes_.emplace_back();
}

void domain_matcher::insert_domain(std::string_view domain) {
    std::uint32_t node_idx = 0;
    std::size_t end = domain.size();
    while (end > 0) {
        const std::size_t dot = domain.rfind('.', end - 1);
        const std::size_t start = (dot == std::string_view::npos) ? 0 : dot + 1;
        const std::string_view label = domain.substr(start, end - start);

        auto& children = trie_nodes_[node_idx].children_;
        auto it = std::lower_bound(children.begin(), children.end(), label, [](const trie_edge& edge, std::string_view key) {
            return edge.label_ < key;
        });
        if (it != children.end() && it->label_ == label) {
            node_idx = it->child_;
        } else {
            const std::uint32_t next_idx = static_cast<std::uint32_t>(trie_nodes_.size());
            const std::ptrdiff_t insert_pos = it - children.begin();
            trie_nodes_.emplace_back();
            auto& refreshed = trie_nodes_[node_idx].children_;
            refreshed.insert(refreshed.begin() + insert_pos, trie_edge{std::string(label), next_idx});
            node_idx = next_idx;
        }
        if (dot == std::string_view::npos) {
            break;
        }
        end = dot;
    }
    trie_nodes_[node_idx].terminal_ = true;
}

bool domain_matcher::match_domain_trie(std::string_view domain) const noexcept {
    if (trie_nodes_.empty() || trie_nodes_[0].children_.empty()) {
        return false;
    }
    std::uint32_t node_idx = 0;
    std::size_t end = domain.size();
    while (end > 0) {
        const std::size_t dot = domain.rfind('.', end - 1);
        const std::size_t start = (dot == std::string_view::npos) ? 0 : dot + 1;
        const std::string_view label = domain.substr(start, end - start);

        const auto& children = trie_nodes_[node_idx].children_;
        const auto it = std::lower_bound(children.begin(), children.end(), label, [](const trie_edge& edge, std::string_view key) {
            return edge.label_ < key;
        });
        if (it == children.end() || it->label_ != label) {
            return false;
        }
        node_idx = it->child_;
        if (trie_nodes_[node_idx].terminal_) {
            return true;
        }
        if (dot == std::string_view::npos) {
            break;
        }
        end = dot;
    }
    return false;
}

bool domain_matcher::add_rule(std::string_view normalized_rule, std::string& error) {
    const auto colon = normalized_rule.find(':');
    const std::string_view typ = (colon == std::string_view::npos) ? std::string_view("domain") : normalized_rule.substr(0, colon);
    const std::string_view pat = (colon == std::string_view::npos) ? normalized_rule : normalized_rule.substr(colon + 1);
    if (pat.empty()) {
        error = "empty rule pattern";
        return false;
    }
    if (typ == "full") {
        full_matches_.emplace(pat);
        return true;
    }
    if (typ == "domain") {
        insert_domain(pat);
        return true;
    }
    if (typ == "keyword") {
        keywords_.emplace_back(pat);
        return true;
    }
    if (typ == "regexp") {
        try {
            regexps_.emplace_back(std::string(pat), std::regex::ECMAScript);
        } catch (const std::regex_error& e) {
            error = std::string("invalid regexp: ") + e.what();
            return false;
        }
        return true;
    }
    error = "unsupported matcher type: " + std::string(typ);
    return false;
}

bool domain_matcher::load_bundled_file(const std::string& path, std::string& error) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        error = "read bundled rule file " + path + ": failed to open";
        return false;
    }
    std::string line;
    while (std::getline(ifs, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        std::string_view sv = trim_sv(line);
        if (sv.empty() || sv.front() == '#') {
            continue;
        }
        if (const auto idx = inline_comment_index(sv); idx != std::string_view::npos) {
            sv = trim_sv(sv.substr(0, idx));
        }
        std::string normalized;
        std::string norm_err;
        if (!normalize_rule(sv, normalized, norm_err)) {
            continue;
        }
        if (!add_rule(normalized, error)) {
            return false;
        }
    }
    return true;
}

bool domain_matcher::match(std::string_view normalized_qname) const {
    while (!normalized_qname.empty() && normalized_qname.back() == '.') {
        normalized_qname.remove_suffix(1);
    }
    if (normalized_qname.empty()) {
        return false;
    }
    if (!full_matches_.empty() && full_matches_.find(normalized_qname) != full_matches_.end()) {
        return true;
    }
    if (match_domain_trie(normalized_qname)) {
        return true;
    }
    for (const auto& kw : keywords_) {
        if (normalized_qname.find(kw) != std::string_view::npos) {
            return true;
        }
    }
    if (!regexps_.empty()) {
        for (const auto& re : regexps_) {
            if (std::regex_search(normalized_qname.begin(), normalized_qname.end(), re)) {
                return true;
            }
        }
    }
    return false;
}

bool domain_matcher::empty() const noexcept {
    return full_matches_.empty() && (trie_nodes_.empty() || trie_nodes_[0].children_.empty()) && keywords_.empty() && regexps_.empty();
}

bool normalize_domain_pattern(std::string_view raw, std::string& out_domain, std::string& error) {
    std::string p;
    p.reserve(raw.size());
    for (unsigned char ch : raw) {
        p.push_back(static_cast<char>(std::tolower(ch)));
    }
    while (!p.empty() && p.back() == '.') {
        p.pop_back();
    }
    if (p.empty() || p.size() > 253 || is_ip_literal(p)) {
        error = "invalid domain pattern";
        return false;
    }
    std::size_t start = 0;
    while (start <= p.size()) {
        std::size_t dot = p.find('.', start);
        if (dot == std::string::npos) {
            dot = p.size();
        }
        const std::size_t len = dot - start;
        if (len == 0 || len > 63) {
            error = "invalid domain label";
            return false;
        }
        if (p[start] == '-' || p[dot - 1] == '-') {
            error = "invalid domain label";
            return false;
        }
        for (std::size_t i = start; i < dot; ++i) {
            const char ch = p[i];
            if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_')) {
                error = "invalid domain label";
                return false;
            }
        }
        if (dot == p.size()) {
            break;
        }
        start = dot + 1;
    }
    out_domain = std::move(p);
    return true;
}

bool normalize_rule(std::string_view line, std::string& out_rule, std::string& error) {
    if (!is_valid_utf8(line)) {
        error = "rule must be valid UTF-8";
        return false;
    }
    for (unsigned char ch : line) {
        if (std::isspace(ch)) {
            error = "rule must be one non-space expression";
            return false;
        }
    }
    const auto colon = line.find(':');
    const std::string_view typ = (colon == std::string_view::npos) ? std::string_view("domain") : line.substr(0, colon);
    const std::string_view pat = (colon == std::string_view::npos) ? line : line.substr(colon + 1);
    if (pat.empty()) {
        error = "rule pattern is empty";
        return false;
    }
    if (typ == "domain" || typ == "full" || typ == "keyword") {
        std::string norm;
        if (!normalize_domain_pattern(pat, norm, error)) {
            return false;
        }
        out_rule = std::string(typ) + ":" + norm;
        return true;
    }
    if (typ == "regexp") {
        if (pat.size() > max_regexp_rule_bytes) {
            error = "regexp rule exceeds 4096 bytes";
            return false;
        }
        try {
            const std::regex re(std::string(pat), std::regex::ECMAScript);
            (void)re;
        } catch (const std::regex_error& e) {
            error = std::string("invalid regexp: ") + e.what();
            return false;
        }
        out_rule = std::string(typ) + ":" + std::string(pat);
        return true;
    }
    error = "unsupported matcher type \"" + std::string(typ) + "\"";
    return false;
}

bool sanitize_rules(std::string_view raw, std::vector<std::string>& out_rules, std::string& out_cleaned, rule_stats& out_stats, std::string& error) {
    if (raw.size() > max_rule_file_bytes) {
        error = "rule file exceeds 1048576 bytes";
        return false;
    }
    out_rules.clear();
    out_cleaned.clear();
    out_stats = rule_stats{};

    std::size_t pos = 0;
    while (pos < raw.size()) {
        std::size_t nl = raw.find('\n', pos);
        if (nl == std::string_view::npos) {
            nl = raw.size();
        }
        std::string_view line = raw.substr(pos, nl - pos);
        pos = nl + 1;

        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        line = trim_sv(line);
        if (line.empty() || line.front() == '#') {
            continue;
        }
        if (const auto idx = inline_comment_index(line); idx != std::string_view::npos) {
            line = trim_sv(line.substr(0, idx));
        }
        out_stats.meaningful_++;
        std::string normalized;
        std::string norm_err;
        if (!normalize_rule(line, normalized, norm_err)) {
            out_stats.rejected_++;
            continue;
        }
        out_rules.push_back(std::move(normalized));
    }

    for (const auto& r : out_rules) {
        out_cleaned += r;
        out_cleaned.push_back('\n');
    }
    return true;
}

bool write_file_atomic(const std::string& path, std::string_view data, std::string& error) {
    namespace fs = std::filesystem;
    mode_t mode = 0644;
    struct stat st{};
    if (::stat(path.c_str(), &st) == 0) {
        mode = st.st_mode & 0777;
    } else if (errno != ENOENT) {
        error = std::string("stat ") + path + ": " + std::strerror(errno);
        return false;
    }

    const fs::path p(path);
    const std::string tmpl = (p.parent_path() / ("." + p.filename().string() + ".tmp-XXXXXX")).string();
    std::vector<char> buf(tmpl.begin(), tmpl.end());
    buf.push_back('\0');
    int fd = ::mkstemp(buf.data());
    if (fd < 0) {
        error = std::string("mkstemp: ") + std::strerror(errno);
        return false;
    }
    const std::string tmp_path(buf.data());
    auto cleanup = [&]() {
        if (fd >= 0) {
            ::close(fd);
        }
        ::unlink(tmp_path.c_str());
    };

    if (::fchmod(fd, mode) != 0) {
        error = std::string("fchmod: ") + std::strerror(errno);
        cleanup();
        return false;
    }
    std::size_t written = 0;
    while (written < data.size()) {
        const ssize_t n = ::write(fd, data.data() + written, data.size() - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            error = std::string("write: ") + std::strerror(errno);
            cleanup();
            return false;
        }
        written += static_cast<std::size_t>(n);
    }
    if (::close(fd) != 0) {
        fd = -1;
        error = std::string("close: ") + std::strerror(errno);
        cleanup();
        return false;
    }
    fd = -1;
    if (::rename(tmp_path.c_str(), path.c_str()) != 0) {
        error = std::string("rename: ") + std::strerror(errno);
        ::unlink(tmp_path.c_str());
        return false;
    }
    return true;
}

managed_rule_file::managed_rule_file(std::string path) :
    path_(std::filesystem::absolute(path).lexically_normal().string()) {}

std::shared_ptr<const domain_matcher> managed_rule_file::build_matcher(const std::vector<std::string>& rules, std::string& error) {
    auto matcher = std::make_shared<domain_matcher>();
    for (const auto& rule : rules) {
        if (!matcher->add_rule(rule, error)) {
            return nullptr;
        }
    }
    return matcher;
}

bool managed_rule_file::restore_or_clear(const std::string& cause, std::shared_ptr<const domain_matcher>& out_matcher, std::string& error) {
    if (loaded_) {
        std::string werr;
        if (!write_file_atomic(path_, last_good_, werr)) {
            error = "restore last valid rule file after " + cause + ": " + werr;
            return false;
        }
        return true;
    }
    std::string werr;
    if (!write_file_atomic(path_, "", werr)) {
        error = "clear invalid initial rule file after " + cause + ": " + werr;
        return false;
    }
    auto matcher = build_matcher({}, error);
    if (!matcher) {
        return false;
    }
    last_good_.clear();
    loaded_ = true;
    out_matcher = std::move(matcher);
    return true;
}

bool managed_rule_file::reload(std::shared_ptr<const domain_matcher>& out_matcher, rule_stats& out_stats, std::size_t& out_accepted, bool& out_unchanged, std::string& error) {
    out_matcher.reset();
    out_stats = rule_stats{};
    out_accepted = 0;
    out_unchanged = false;

    std::ifstream ifs(path_, std::ios::binary);
    if (!ifs) {
        if (errno == ENOENT) {
            return restore_or_clear("rule file was removed", out_matcher, error);
        }
        error = "read rule file: " + std::string(std::strerror(errno));
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    const std::string raw = oss.str();

    std::vector<std::string> rules;
    std::string cleaned;
    if (!sanitize_rules(raw, rules, cleaned, out_stats, error)) {
        return restore_or_clear(error, out_matcher, error);
    }

    if (out_stats.meaningful_ > 0 && rules.empty() && loaded_) {
        std::string werr;
        if (!write_file_atomic(path_, last_good_, werr)) {
            error = "restore last valid rule file: " + werr;
            return false;
        }
        out_unchanged = true;
        return true;
    }

    if (raw != cleaned) {
        std::string werr;
        if (!write_file_atomic(path_, cleaned, werr)) {
            error = "write sanitized rule file: " + werr;
            return false;
        }
    }

    // Short-circuit BEFORE rebuilding the matcher when sanitized content has not changed.
    if (loaded_ && last_good_ == cleaned) {
        out_unchanged = true;
        out_accepted = rules.size();
        return true;
    }

    auto matcher = build_matcher(rules, error);
    if (!matcher) {
        return false;
    }

    last_good_ = std::move(cleaned);
    loaded_ = true;
    out_accepted = rules.size();
    out_matcher = std::move(matcher);
    return true;
}

std::shared_ptr<const domain_matcher> build_private_domains_matcher() {
    auto matcher = std::make_shared<domain_matcher>();
    std::string err;
    for (const char* d : {"domain:localhost", "domain:local", "domain:lan", "domain:home.arpa", "domain:internal"}) {
        (void)matcher->add_rule(d, err);
    }
    return matcher;
}

}  // namespace veladns
