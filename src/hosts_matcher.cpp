#include "hosts_matcher.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <cstring>
#include <filesystem>
#include <utility>

#include "domain_rules.hpp"

namespace veladns {

namespace {

std::string_view trim_sv(std::string_view s) noexcept {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
    }
    return s;
}

std::string_view strip_trailing_dots(std::string_view s) noexcept {
    while (!s.empty() && s.back() == '.') {
        s.remove_suffix(1);
    }
    return s;
}

std::string ipv4_to_ptr(const std::array<std::uint8_t, 4>& addr) {
    return std::to_string(addr[3]) + "." +
        std::to_string(addr[2]) + "." +
        std::to_string(addr[1]) + "." +
        std::to_string(addr[0]) + ".in-addr.arpa";
}

std::string ipv6_to_ptr(const std::array<std::uint8_t, 16>& addr) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(72);
    for (int i = 15; i >= 0; --i) {
        const std::uint8_t b = addr[static_cast<std::size_t>(i)];
        out.push_back(hex[b & 0x0Fu]);
        out.push_back('.');
        out.push_back(hex[(b >> 4) & 0x0Fu]);
        out.push_back('.');
    }
    out += "ip6.arpa";
    return out;
}

bool parse_ip_literal(
    const std::string& token,
    bool& out_is_v6,
    std::array<std::uint8_t, 4>& out_v4,
    std::array<std::uint8_t, 16>& out_v6,
    std::string& out_canonical_ip) {
    struct in_addr a4{};
    if (::inet_pton(AF_INET, token.c_str(), &a4) == 1) {
        std::memcpy(out_v4.data(), &a4.s_addr, 4);
        char buf[INET_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET, &a4, buf, sizeof(buf)) == nullptr) {
            return false;
        }
        out_is_v6 = false;
        out_canonical_ip = buf;
        return true;
    }
    struct in6_addr a6{};
    if (::inet_pton(AF_INET6, token.c_str(), &a6) == 1) {
        std::memcpy(out_v6.data(), a6.s6_addr, 16);
        char buf[INET6_ADDRSTRLEN]{};
        if (::inet_ntop(AF_INET6, &a6, buf, sizeof(buf)) == nullptr) {
            return false;
        }
        out_is_v6 = true;
        out_canonical_ip = buf;
        return true;
    }
    return false;
}

}  // namespace

const hosts_matcher::entry* hosts_matcher::find_host(std::string_view normalized_qname) const noexcept {
    normalized_qname = strip_trailing_dots(normalized_qname);
    if (normalized_qname.empty()) {
        return nullptr;
    }
    const auto it = hosts_.find(normalized_qname);
    if (it == hosts_.end()) {
        return nullptr;
    }
    return &it->second;
}

const std::vector<std::string>* hosts_matcher::find_ptr(std::string_view normalized_ptr_qname) const noexcept {
    normalized_ptr_qname = strip_trailing_dots(normalized_ptr_qname);
    if (normalized_ptr_qname.empty()) {
        return nullptr;
    }
    const auto it = ptrs_.find(normalized_ptr_qname);
    if (it == ptrs_.end()) {
        return nullptr;
    }
    return &it->second;
}

void hosts_matcher::load_text(std::string_view raw, hosts_stats& out_stats, std::string& out_canonical) {
    hosts_.clear();
    ptrs_.clear();
    out_stats = hosts_stats{};
    out_canonical.clear();

    std::vector<std::string_view> tokens;
    std::vector<std::string> norm_hosts;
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
        if (const auto hash = line.find('#'); hash != std::string_view::npos) {
            line = line.substr(0, hash);
        }
        line = trim_sv(line);
        if (line.empty()) {
            continue;
        }
        out_stats.meaningful_++;

        tokens.clear();
        std::size_t idx = 0;
        while (idx < line.size()) {
            while (idx < line.size() && std::isspace(static_cast<unsigned char>(line[idx]))) {
                ++idx;
            }
            if (idx >= line.size()) {
                break;
            }
            const std::size_t start = idx;
            while (idx < line.size() && !std::isspace(static_cast<unsigned char>(line[idx]))) {
                ++idx;
            }
            tokens.push_back(line.substr(start, idx - start));
        }

        if (tokens.size() < 2) {
            out_stats.rejected_++;
            continue;
        }

        bool is_v6 = false;
        std::array<std::uint8_t, 4> v4{};
        std::array<std::uint8_t, 16> v6{};
        std::string canonical_ip;
        if (!parse_ip_literal(std::string(tokens[0]), is_v6, v4, v6, canonical_ip)) {
            out_stats.rejected_++;
            continue;
        }

        norm_hosts.clear();
        norm_hosts.reserve(tokens.size() - 1);
        bool valid_line = true;
        std::string norm_err;
        for (std::size_t i = 1; i < tokens.size(); ++i) {
            std::string norm;
            if (!normalize_domain_pattern(tokens[i], norm, norm_err)) {
                valid_line = false;
                break;
            }
            norm_hosts.push_back(std::move(norm));
        }
        if (!valid_line || norm_hosts.empty()) {
            out_stats.rejected_++;
            continue;
        }

        out_stats.accepted_++;
        out_canonical += canonical_ip;
        auto& names = ptrs_[is_v6 ? ipv6_to_ptr(v6) : ipv4_to_ptr(v4)];
        for (auto& h : norm_hosts) {
            out_canonical.push_back(' ');
            out_canonical += h;
            auto& [host, addresses] = *hosts_.try_emplace(std::move(h)).first;
            // A new forward mapping is also a new PTR. Never scan a shared IP's alias list.
            const auto add = [&](auto& records, const auto& address) {
                if (std::find(records.begin(), records.end(), address) == records.end()) {
                    records.push_back(address);
                    names.push_back(host);
                }
            };
            if (is_v6) {
                add(addresses.ipv6_, v6);
            } else {
                add(addresses.ipv4_, v4);
            }
        }
        out_canonical.push_back('\n');
    }
}

managed_hosts_file::managed_hosts_file(std::string path) :
    path_(std::filesystem::absolute(path).lexically_normal().string()) {}

bool managed_hosts_file::reload(
    std::shared_ptr<const hosts_matcher>& out_matcher,
    hosts_stats& out_stats,
    bool& out_unchanged,
    std::string& out_warning,
    std::string& error,
    std::string_view initial_defaults_dir) {
    out_matcher.reset();
    out_stats = hosts_stats{};
    out_unchanged = false;
    out_warning.clear();

    std::string raw;
    const auto status = read_managed_file(path_, loaded_ ? std::string_view{} : initial_defaults_dir, raw, error);
    if (status == rule_file_status::failed) {
        return false;
    }

    auto matcher = std::make_shared<hosts_matcher>();
    std::string canonical;
    matcher->load_text(raw, out_stats, canonical);

    if (out_stats.meaningful_ > 0 && out_stats.accepted_ == 0) {
        if (loaded_) {
            out_unchanged = true;
            out_warning = "all entries in hosts file are invalid; keeping previous snapshot";
            return true;
        }
        out_warning = "all entries in hosts file are invalid; starting with empty hosts";
    }

    if (loaded_ && last_canonical_ == canonical) {
        out_unchanged = true;
        return true;
    }

    last_canonical_ = std::move(canonical);
    loaded_ = true;
    out_matcher = std::move(matcher);
    return true;
}

}  // namespace veladns
