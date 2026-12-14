#include "domain_rules.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <bit>
#include <cctype>
#include <cerrno>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <utility>

namespace veladns {

namespace {

rule_file_status read_rule_bytes(const std::string& path, std::string& raw, std::string& error) {
    const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) {
        if (errno == ENOENT) {
            return rule_file_status::missing;
        }
        error = "open " + path + ": " + std::strerror(errno);
        return rule_file_status::failed;
    }
    struct scoped_fd final {
        int fd_;
        ~scoped_fd() {
            ::close(fd_);
        }
    } guard{fd};

    struct stat st{};
    if (::fstat(fd, &st) != 0) {
        error = "stat " + path + ": " + std::strerror(errno);
        return rule_file_status::failed;
    }
    if (!S_ISREG(st.st_mode)) {
        error = "read " + path + ": not a regular file";
        return rule_file_status::failed;
    }
    if (static_cast<std::uintmax_t>(st.st_size) > raw.max_size()) {
        error = "read " + path + ": file too large for this architecture";
        return rule_file_status::failed;
    }
    raw.reserve(static_cast<std::size_t>(st.st_size));

    // Size is only a hint: the file can grow while being read.
    char buf[8192];
    for (;;) {
        const ssize_t n = ::read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            error = "read " + path + ": " + std::strerror(errno);
            return rule_file_status::failed;
        }
        if (n == 0) {
            return rule_file_status::ok;
        }
        if (static_cast<std::size_t>(n) > raw.max_size() - raw.size()) {
            error = "read " + path + ": file too large for this architecture";
            return rule_file_status::failed;
        }
        raw.append(buf, static_cast<std::size_t>(n));
    }
}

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

rule_file_status read_managed_file(const std::string& path, std::string_view initial_defaults_dir, std::string& raw, std::string& error) {
    raw.clear();
    const auto status = read_rule_bytes(path, raw, error);
    if (status == rule_file_status::missing && !initial_defaults_dir.empty()) {
        const auto fallback = std::filesystem::path(initial_defaults_dir) / std::filesystem::path(path).filename();
        return read_rule_bytes(fallback.string(), raw, error);
    }
    return status;
}

namespace {

// Continue FNV-1a from the previous label, including the separating dot.
constexpr std::uint32_t suffix_seed = 2166136261u;

std::uint32_t extend_suffix(std::string_view name, std::size_t& start, std::uint32_t hash) noexcept {
    do {
        hash = (hash ^ static_cast<unsigned char>(name[--start])) * 16777619u;
    } while (start != 0 && name[start - 1] != '.');
    return hash;
}

struct byte_range final {
    unsigned char first_{0};
    unsigned char last_{255};
};

// Extract a necessary, not sufficient, condition for a match. Keep the first run of
// fixed-width atoms outside groups. Alternatives and unfamiliar syntax must never
// exclude a match, even if they occur after the window is full.
template <std::size_t N>
std::array<byte_range, N> required_window(std::string_view pattern) noexcept {
    std::array<byte_range, N> window{};
    std::size_t used = 0;
    std::size_t depth = 0;
    bool complete = false;
    while (!pattern.empty()) {
        const auto c = static_cast<unsigned char>(pattern.front());
        pattern.remove_prefix(1);
        byte_range atom;
        if (c == '\\') {
            if (pattern.empty()) {
                return {};
            }
            const char escaped = pattern.front();
            pattern.remove_prefix(1);
            if (escaped == '.') {
                atom = {'.', '.'};
            } else if (escaped == 'd') {
                atom = {'0', '9'};
            } else if (escaped != 'w' && escaped != 's' && escaped != 'S') {
                return {};
            }
        } else if (c == '[') {
            const auto end = pattern.find(']');
            if (end == std::string_view::npos) {
                return {};
            }
            const auto cls = pattern.substr(0, end);
            for (std::size_t i = 0; i < cls.size(); ++i) {
                if (cls[i] == '[' || (cls[i] == '\\' && (++i == cls.size() || cls[i] != '.'))) {
                    return {};
                }
            }
            if (cls.size() == 3 && cls[1] == '-' && std::isalnum(static_cast<unsigned char>(cls[0])) && std::isalnum(static_cast<unsigned char>(cls[2]))) {
                atom = {static_cast<unsigned char>(cls[0]), static_cast<unsigned char>(cls[2])};
            }
            pattern.remove_prefix(end + 1);
        } else if (c == '{') {
            const auto end = pattern.find_first_not_of("0123456789,");
            if (end == std::string_view::npos || pattern[end] != '}') {
                return {};
            }
            pattern.remove_prefix(end + 1);
        } else if (c == '(') {
            ++depth;
        } else if (c == ')') {
            --depth;
        } else if (c == '|' && depth == 0) {
            return {};
        } else if (std::isalnum(c) || c == '-' || c == '_') {
            atom = {c, c};
        }

        // A quantified atom may be absent. '+' requires at least one but ends the run.
        if (depth != 0 || atom.last_ == 255 || pattern.starts_with('?') || pattern.starts_with('*') || pattern.starts_with('{')) {
            if (used >= 2) {
                complete = true;
            } else {
                used = 0;
            }
        } else if (!complete && used < N) {
            window[used++] = atom;
        }
    }
    // Left-pad short runs with wildcards so every match ends in the last column.
    if (used < N) {
        std::copy_backward(window.begin(), window.begin() + used, window.end());
        std::fill_n(window.begin(), N - used, byte_range{});
    }
    return window;
}

}  // namespace

void domain_matcher::regexp_filter::add(std::string_view pattern, std::size_t bit) {
    const auto window = required_window<width>(pattern);
    for (std::size_t pos = 0; pos < width; ++pos) {
        for (unsigned c = window[pos].first_; c <= window[pos].last_; ++c) {
            masks_[c][pos] |= std::uint64_t{1} << bit;
        }
    }
}

std::uint64_t domain_matcher::regexp_filter::candidates(std::string_view name) const noexcept {
    // Shift-And for 64 independent windows at once. Initial padding lets a short
    // window match at byte zero; an unconstrained regexp is always a candidate.
    row active = masks_[0];
    std::uint64_t possible = 0;
    for (unsigned char c : name) {
        const auto& mask = masks_[c];
        for (std::size_t i = width - 1; i > 0; --i) {
            active[i] = active[i - 1] & mask[i];
        }
        active[0] = mask[0];
        possible |= active.back();
    }
    return possible;
}

void domain_matcher::grow_trie() {
    std::vector<trie_node> grown(std::max<std::size_t>(8, nodes_.size() * 2));
    const auto mask = grown.size() - 1;
    for (const auto& node : nodes_) {
        if (node.length_ != 0) {
            auto pos = node.hash_ & mask;
            while (grown[pos].length_ != 0) {
                pos = (pos + 1) & mask;
            }
            grown[pos] = node;
        }
    }
    nodes_.swap(grown);
}

std::size_t domain_matcher::find_node(std::string_view suffix, std::uint32_t hash) const noexcept {
    const auto mask = nodes_.size() - 1;
    auto pos = hash & mask;
    while (nodes_[pos].length_ != 0) {
        const auto& node = nodes_[pos];
        if (node.hash_ == hash && std::string_view(names_.data() + node.offset_, node.length_) == suffix) {
            break;
        }
        pos = (pos + 1) & mask;
    }
    return pos;
}

void domain_matcher::insert_domain(std::string_view domain, bool full) {
    const auto offset = names_.size();
    auto hash = suffix_seed;
    std::size_t start = domain.size();
    do {
        if (used_ >= nodes_.size() - nodes_.size() / 4) {
            grow_trie();
        }
        hash = extend_suffix(domain, start, hash);
        const auto suffix = domain.substr(start);
        auto& node = nodes_[find_node(suffix, hash)];
        if (node.length_ == 0) {
            if (names_.size() == offset) {
                names_.append(domain);
            }
            node = {offset + start, hash, static_cast<std::uint8_t>(suffix.size())};
            ++used_;
        }
        if (node.suffix_) {
            return;
        }
        if (start != 0) {
            node.children_ = true;
        } else if (full) {
            node.full_ = true;
        } else {
            node.suffix_ = true;
        }
    } while (start != 0);
}

bool domain_matcher::match_domain_trie(std::string_view domain) const noexcept {
    if (nodes_.empty()) {
        return false;
    }
    auto hash = suffix_seed;
    std::size_t start = domain.size();
    do {
        hash = extend_suffix(domain, start, hash);
        const auto& node = nodes_[find_node(domain.substr(start), hash)];
        if (node.suffix_ || (start == 0 && node.full_)) {
            return true;
        }
        if (!node.children_) {
            return false;
        }
    } while (start != 0);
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
    if (typ == "full" || typ == "domain") {
        insert_domain(pat, typ == "full");
        return true;
    }
    if (typ == "keyword") {
        keywords_.emplace_back(pat);
        return true;
    }
    if (typ == "regexp") {
        try {
            regexps_.emplace_back(pat.begin(), pat.end(), std::regex::ECMAScript);
            const auto bit = (regexps_.size() - 1) % regexp_filter::batch_size;
            if (bit == 0) {
                filters_.emplace_back();
            }
            filters_.back().add(pat, bit);
        } catch (const std::regex_error& e) {
            error = std::string("invalid regexp: ") + e.what();
            return false;
        }
        return true;
    }
    error = "unsupported matcher type: " + std::string(typ);
    return false;
}

void domain_matcher::finalize() noexcept {
    names_.shrink_to_fit();
    keywords_.shrink_to_fit();
    regexps_.shrink_to_fit();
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
    finalize();
    return true;
}

bool domain_matcher::match(std::string_view normalized_qname) const {
    while (!normalized_qname.empty() && normalized_qname.back() == '.') {
        normalized_qname.remove_suffix(1);
    }
    if (normalized_qname.empty()) {
        return false;
    }
    if (match_domain_trie(normalized_qname)) {
        return true;
    }
    for (const auto& kw : keywords_) {
        if (normalized_qname.find(kw) != std::string_view::npos) {
            return true;
        }
    }
    std::size_t base = 0;
    for (const auto& filter : filters_) {
        for (auto bits = filter.candidates(normalized_qname); bits != 0; bits &= bits - 1) {
            const auto& re = regexps_[base + std::countr_zero(bits)];
            if (std::regex_search(normalized_qname.begin(), normalized_qname.end(), re)) {
                return true;
            }
        }
        base += regexp_filter::batch_size;
    }
    return false;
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
        if (dot == std::string_view::npos) {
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
        try {
            const std::regex re(pat.begin(), pat.end(), std::regex::ECMAScript);
            (void)re;
        } catch (const std::regex_error& e) {
            error = std::string("invalid regexp: ") + e.what();
            return false;
        }
        out_rule = line;
        return true;
    }
    error = "unsupported matcher type \"" + std::string(typ) + "\"";
    return false;
}

void sanitize_rules(std::string_view raw, std::string& out_cleaned, rule_stats& out_stats) {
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
        out_cleaned += normalized;
        out_cleaned.push_back('\n');
    }
}

managed_rule_file::managed_rule_file(std::string path) :
    path_(std::filesystem::absolute(path).lexically_normal().string()) {}

std::shared_ptr<const domain_matcher> managed_rule_file::build_matcher(std::string_view canonical, std::string& error) {
    auto matcher = std::make_shared<domain_matcher>();
    // sanitize_rules terminates every accepted rule with a newline.
    while (!canonical.empty()) {
        const auto nl = canonical.find('\n');
        if (!matcher->add_rule(canonical.substr(0, nl), error)) {
            return nullptr;
        }
        canonical.remove_prefix(nl + 1);
    }
    matcher->finalize();
    return matcher;
}

bool managed_rule_file::reload(
    std::shared_ptr<const domain_matcher>& out_matcher,
    rule_stats& out_stats,
    std::size_t& out_accepted,
    bool& out_unchanged,
    std::string& out_warning,
    std::string& error,
    std::string_view initial_defaults_dir) {
    out_matcher.reset();
    out_stats = rule_stats{};
    out_accepted = 0;
    out_unchanged = false;
    out_warning.clear();

    std::string canonical;
    {
        std::string raw;
        if (read_managed_file(path_, loaded_ ? std::string_view{} : initial_defaults_dir, raw, error) == rule_file_status::failed) {
            return false;
        }
        sanitize_rules(raw, canonical, out_stats);
    }
    out_accepted = out_stats.meaningful_ - out_stats.rejected_;
    if (out_stats.meaningful_ > 0 && out_accepted == 0) {
        if (loaded_) {
            out_unchanged = true;
            out_warning = "all entries in rule file are invalid; keeping previous snapshot";
            return true;
        }
        out_warning = "all entries in rule file are invalid; starting with empty rules";
    }

    if (loaded_ && last_canonical_ == canonical) {
        out_unchanged = true;
        return true;
    }

    auto matcher = build_matcher(canonical, error);
    if (!matcher) {
        return false;
    }

    last_canonical_ = std::move(canonical);
    loaded_ = true;
    out_matcher = std::move(matcher);
    return true;
}

domain_matcher build_private_domains_matcher() {
    domain_matcher matcher;
    std::string err;
    for (const char* d : {
             // Private and RFC 6761 special-use suffixes (excluding .test/.example used by verification suites).
             "domain:localhost",
             "domain:local",
             "domain:localdomain",
             "domain:lan",
             "domain:home.arpa",
             "domain:internal",
             "domain:corp",
             "domain:home",
             "domain:onion",
             "domain:invalid",
             // RFC 6303 IPv4 reverse zones, CGNAT, documentation nets, and Mihomo Fake-IP (198.18.0.0/15).
             "domain:0.in-addr.arpa",
             "domain:10.in-addr.arpa",
             "domain:127.in-addr.arpa",
             "domain:254.169.in-addr.arpa",
             "domain:168.192.in-addr.arpa",
             "domain:255.255.255.255.in-addr.arpa",
             "domain:18.198.in-addr.arpa",
             "domain:19.198.in-addr.arpa",
             "domain:2.0.192.in-addr.arpa",
             "domain:100.51.198.in-addr.arpa",
             "domain:113.0.203.in-addr.arpa",
             // IPv6 loopback, unspecified, ULA fc00::/7 (covers Mihomo Fake-IPv6 fdfe::), link-local fe80::/10, 2001:db8::/32.
             "domain:1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
             "domain:0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
             "domain:c.f.ip6.arpa",
             "domain:d.f.ip6.arpa",
             "domain:8.e.f.ip6.arpa",
             "domain:9.e.f.ip6.arpa",
             "domain:a.e.f.ip6.arpa",
             "domain:b.e.f.ip6.arpa",
             "domain:8.b.d.0.1.0.0.2.ip6.arpa",
         }) {
        (void)matcher.add_rule(d, err);
    }
    for (int b = 16; b <= 31; ++b) {
        (void)matcher.add_rule("domain:" + std::to_string(b) + ".172.in-addr.arpa", err);
    }
    for (int b = 64; b <= 127; ++b) {
        (void)matcher.add_rule("domain:" + std::to_string(b) + ".100.in-addr.arpa", err);
    }
    matcher.finalize();
    return matcher;
}

}  // namespace veladns
