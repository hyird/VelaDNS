#include "cidr_set.hpp"

#include <arpa/inet.h>

#include <algorithm>
#include <cctype>
#include <fstream>
#include <sstream>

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

}  // namespace

bool cidr_set::parse_ipv4(std::string_view text, std::uint32_t& out_host_order) noexcept {
    std::uint32_t result = 0;
    std::size_t pos = 0;
    for (int part = 0; part < 4; ++part) {
        if (pos >= text.size()) {
            return false;
        }
        const std::size_t dot = (part < 3) ? text.find('.', pos) : text.size();
        if (part < 3 && dot == std::string_view::npos) {
            return false;
        }
        const std::string_view seg = text.substr(pos, dot - pos);
        if (seg.empty() || seg.size() > 3) {
            return false;
        }
        if (seg.size() > 1 && seg[0] == '0') {
            return false;
        }
        std::uint32_t val = 0;
        for (char ch : seg) {
            if (ch < '0' || ch > '9') {
                return false;
            }
            val = val * 10 + static_cast<std::uint32_t>(ch - '0');
        }
        if (val > 255) {
            return false;
        }
        result = (result << 8) | val;
        pos = dot + 1;
    }
    if (pos != text.size() + 1) {
        return false;
    }
    out_host_order = result;
    return true;
}

bool cidr_set::load_file(const std::string& path, std::string& error) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        error = "failed to open CIDR file: " + path;
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    return load_text(oss.str(), error);
}

bool cidr_set::load_text(std::string_view text, std::string& error) {
    ranges_.clear();
    std::size_t pos = 0;
    while (pos < text.size()) {
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            nl = text.size();
        }
        std::string_view line = text.substr(pos, nl - pos);
        pos = nl + 1;

        if (const auto hash = line.find('#'); hash != std::string_view::npos) {
            line = line.substr(0, hash);
        }
        line = trim_sv(line);
        if (line.empty()) {
            continue;
        }

        std::string_view ip_part = line;
        const bool is_ipv6_candidate = (line.find(':') != std::string_view::npos);
        int prefix = is_ipv6_candidate ? 128 : 32;
        if (const auto slash = line.find('/'); slash != std::string_view::npos) {
            ip_part = line.substr(0, slash);
            const std::string_view mask_part = line.substr(slash + 1);
            if (mask_part.empty() || mask_part.size() > 3) {
                error = "invalid CIDR prefix: " + std::string(line);
                return false;
            }
            int p = 0;
            for (char ch : mask_part) {
                if (ch < '0' || ch > '9') {
                    error = "invalid CIDR prefix: " + std::string(line);
                    return false;
                }
                p = p * 10 + (ch - '0');
            }
            const int max_prefix = is_ipv6_candidate ? 128 : 32;
            if (p < 0 || p > max_prefix) {
                error = "CIDR prefix out of range: " + std::string(line);
                return false;
            }
            prefix = p;
        }

        if (is_ipv6_candidate) {
            struct in6_addr addr6{};
            const std::string ip6_str(ip_part);
            if (::inet_pton(AF_INET6, ip6_str.c_str(), &addr6) != 1) {
                error = "invalid IPv6 address in CIDR: " + std::string(line);
                return false;
            }
            // CN classification operates on IPv4 answers; skip valid IPv6 CIDRs from mixed rulesets.
            continue;
        }

        std::uint32_t ip = 0;
        if (!parse_ipv4(ip_part, ip)) {
            error = "invalid IPv4 address in CIDR: " + std::string(line);
            return false;
        }
        const std::uint32_t mask = (prefix == 0) ? 0u : (~0u << (32 - prefix));
        const std::uint32_t start = ip & mask;
        const std::uint32_t end = start | ~mask;
        ranges_.push_back(range{start, end});
    }
    finalize();
    return true;
}

void cidr_set::finalize() {
    if (ranges_.empty()) {
        return;
    }
    std::sort(ranges_.begin(), ranges_.end(), [](const range& a, const range& b) {
        return a.start_ < b.start_ || (a.start_ == b.start_ && a.end_ < b.end_);
    });
    std::size_t write = 0;
    for (std::size_t i = 1; i < ranges_.size(); ++i) {
        const auto& cur = ranges_[i];
        auto& prev = ranges_[write];
        if (cur.start_ <= prev.end_ || (prev.end_ != 0xFFFFFFFFu && cur.start_ == prev.end_ + 1)) {
            if (cur.end_ > prev.end_) {
                prev.end_ = cur.end_;
            }
        } else {
            ranges_[++write] = cur;
        }
    }
    ranges_.resize(write + 1);
}

bool cidr_set::contains(std::uint32_t ipv4_host_order) const noexcept {
    if (ranges_.empty()) {
        return false;
    }
    auto it = std::upper_bound(ranges_.begin(), ranges_.end(), ipv4_host_order, [](std::uint32_t ip, const range& r) {
        return ip < r.start_;
    });
    if (it == ranges_.begin()) {
        return false;
    }
    --it;
    return ipv4_host_order >= it->start_ && ipv4_host_order <= it->end_;
}

}  // namespace veladns
