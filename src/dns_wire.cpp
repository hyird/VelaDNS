#include "dns_wire.hpp"

#include <algorithm>
#include <cctype>
#include <utility>

namespace veladns {

namespace {

constexpr int max_name_jumps = 16;
constexpr std::size_t max_dns_name_length = 255;

inline std::uint16_t read_u16(const std::uint8_t* p) noexcept {
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8) | p[1]);
}

inline std::uint32_t read_u32(const std::uint8_t* p) noexcept {
    return (static_cast<std::uint32_t>(p[0]) << 24) |
        (static_cast<std::uint32_t>(p[1]) << 16) |
        (static_cast<std::uint32_t>(p[2]) << 8) |
        static_cast<std::uint32_t>(p[3]);
}

inline void write_u16(std::uint8_t* p, std::uint16_t v) noexcept {
    p[0] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<std::uint8_t>(v & 0xFFu);
}

inline void write_u32(std::uint8_t* p, std::uint32_t v) noexcept {
    p[0] = static_cast<std::uint8_t>((v >> 24) & 0xFFu);
    p[1] = static_cast<std::uint8_t>((v >> 16) & 0xFFu);
    p[2] = static_cast<std::uint8_t>((v >> 8) & 0xFFu);
    p[3] = static_cast<std::uint8_t>(v & 0xFFu);
}

inline void append_u16(std::vector<std::uint8_t>& buf, std::uint16_t v) {
    buf.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFu));
    buf.push_back(static_cast<std::uint8_t>(v & 0xFFu));
}

inline void append_u32(std::vector<std::uint8_t>& buf, std::uint32_t v) {
    buf.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFFu));
    buf.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFFu));
    buf.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFu));
    buf.push_back(static_cast<std::uint8_t>(v & 0xFFu));
}

bool read_dns_name(std::span<const std::uint8_t> pkt, std::size_t offset, std::size_t& next_offset, std::string* out_name) {
    if (offset >= pkt.size()) {
        return false;
    }
    std::string name;
    std::size_t pos = offset;
    bool jumped = false;
    std::size_t end_pos = 0;
    int jumps = 0;

    while (true) {
        if (pos >= pkt.size()) {
            return false;
        }
        const std::uint8_t len = pkt[pos];
        if (len == 0) {
            if (!jumped) {
                end_pos = pos + 1;
            }
            break;
        }
        if ((len & 0xC0u) == 0xC0u) {
            if (pos + 1 >= pkt.size()) {
                return false;
            }
            const std::uint16_t ptr = static_cast<std::uint16_t>(((len & 0x3Fu) << 8) | pkt[pos + 1]);
            if (ptr >= pkt.size()) {
                return false;
            }
            if (!jumped) {
                end_pos = pos + 2;
                jumped = true;
            }
            if (++jumps > max_name_jumps) {
                return false;
            }
            pos = ptr;
            continue;
        }
        if ((len & 0xC0u) != 0) {
            return false;
        }
        if (pos + 1 + len > pkt.size()) {
            return false;
        }
        if (out_name != nullptr) {
            if (!name.empty()) {
                name.push_back('.');
            }
            if (name.size() + len > max_dns_name_length) {
                return false;
            }
            for (std::size_t i = 0; i < len; ++i) {
                name.push_back(static_cast<char>(std::tolower(pkt[pos + 1 + i])));
            }
        }
        pos += 1 + len;
    }

    next_offset = end_pos;
    if (out_name != nullptr) {
        *out_name = std::move(name);
    }
    return true;
}

bool skip_rr(std::span<const std::uint8_t> pkt, std::size_t& pos, std::uint16_t& type, std::uint16_t& rclass, std::uint32_t& ttl, std::size_t& rdata_off, std::uint16_t& rdlen) {
    std::size_t next = 0;
    if (!read_dns_name(pkt, pos, next, nullptr)) {
        return false;
    }
    if (next + 10 > pkt.size()) {
        return false;
    }
    type = read_u16(pkt.data() + next);
    rclass = read_u16(pkt.data() + next + 2);
    ttl = read_u32(pkt.data() + next + 4);
    rdlen = read_u16(pkt.data() + next + 8);
    rdata_off = next + 10;
    if (rdata_off + rdlen > pkt.size()) {
        return false;
    }
    pos = rdata_off + rdlen;
    return true;
}

template <typename fn_type>
bool mutate_non_opt_ttls(std::vector<std::uint8_t>& pkt, fn_type&& fn) {
    if (pkt.size() < 12) {
        return false;
    }
    const std::uint16_t qdcount = read_u16(pkt.data() + 4);
    const std::uint16_t ancount = read_u16(pkt.data() + 6);
    const std::uint16_t nscount = read_u16(pkt.data() + 8);
    const std::uint16_t arcount = read_u16(pkt.data() + 10);

    std::size_t pos = 12;
    for (std::uint16_t i = 0; i < qdcount; ++i) {
        std::size_t next = 0;
        if (!read_dns_name(pkt, pos, next, nullptr) || next + 4 > pkt.size()) {
            return false;
        }
        pos = next + 4;
    }

    const std::uint32_t total_rr = static_cast<std::uint32_t>(ancount) + nscount + arcount;
    for (std::uint32_t i = 0; i < total_rr; ++i) {
        std::size_t next = 0;
        if (!read_dns_name(pkt, pos, next, nullptr) || next + 10 > pkt.size()) {
            return false;
        }
        const std::uint16_t type = read_u16(pkt.data() + next);
        const std::uint16_t rdlen = read_u16(pkt.data() + next + 8);
        if (next + 10 + rdlen > pkt.size()) {
            return false;
        }
        if (type != dns_type_opt) {
            const std::uint32_t ttl = read_u32(pkt.data() + next + 4);
            write_u32(pkt.data() + next + 4, fn(ttl));
        }
        pos = next + 10 + rdlen;
    }
    return true;
}

std::vector<std::uint8_t> build_synthetic_reply(const parsed_query& query, std::span<const std::uint8_t> original_request, std::uint8_t rcode, bool truncated) {
    std::vector<std::uint8_t> reply;
    const std::size_t q_len = (query.question_end_ > 12 && query.question_end_ <= original_request.size()) ? (query.question_end_ - 12) : 0;
    reply.reserve(12 + q_len + (query.has_edns_ ? 11 : 0));

    std::uint16_t flags = static_cast<std::uint16_t>(0x8080u | (query.rd() ? 0x0100u : 0x0000u) | static_cast<std::uint16_t>(rcode & 0x0Fu));
    if (truncated) {
        flags |= 0x0200u;  // TC=1
    }
    append_u16(reply, query.id_);
    append_u16(reply, flags);
    append_u16(reply, q_len > 0 ? 1 : 0);
    append_u16(reply, 0);
    append_u16(reply, 0);
    append_u16(reply, query.has_edns_ ? 1 : 0);

    if (q_len > 0) {
        reply.insert(reply.end(), original_request.begin() + 12, original_request.begin() + static_cast<std::ptrdiff_t>(query.question_end_));
    }
    if (query.has_edns_) {
        reply.push_back(0x00);
        append_u16(reply, dns_type_opt);
        append_u16(reply, 1232);
        append_u32(reply, query.edns_do_ ? 0x00008000u : 0x00000000u);
        append_u16(reply, 0);
    }
    return reply;
}

}  // namespace

const char* rcode_name(std::uint8_t rcode) noexcept {
    switch (rcode) {
        case dns_rcode_noerror:
            return "NOERROR";
        case dns_rcode_formerr:
            return "FORMERR";
        case dns_rcode_servfail:
            return "SERVFAIL";
        case dns_rcode_nxdomain:
            return "NXDOMAIN";
        case dns_rcode_notimp:
            return "NOTIMP";
        case dns_rcode_refused:
            return "REFUSED";
        default:
            return "UNKNOWN";
    }
}

bool parse_query(std::span<const std::uint8_t> packet, parsed_query& out) {
    if (packet.size() < 12) {
        return false;
    }
    const std::uint16_t id = read_u16(packet.data());
    const std::uint16_t flags = read_u16(packet.data() + 2);
    const std::uint16_t qdcount = read_u16(packet.data() + 4);
    const std::uint16_t ancount = read_u16(packet.data() + 6);
    const std::uint16_t nscount = read_u16(packet.data() + 8);
    const std::uint16_t arcount = read_u16(packet.data() + 10);

    if ((flags & 0x8000u) != 0 || qdcount != 1) {
        return false;
    }

    std::size_t pos = 12;
    std::string qname;
    if (!read_dns_name(packet, pos, pos, &qname) || pos + 4 > packet.size()) {
        return false;
    }
    const std::uint16_t qtype = read_u16(packet.data() + pos);
    const std::uint16_t qclass = read_u16(packet.data() + pos + 2);
    pos += 4;
    const std::size_t question_end = pos;

    const std::uint32_t skip_non_ar = static_cast<std::uint32_t>(ancount) + nscount;
    for (std::uint32_t i = 0; i < skip_non_ar; ++i) {
        std::uint16_t t = 0;
        std::uint16_t c = 0;
        std::uint16_t rdlen = 0;
        std::uint32_t ttl = 0;
        std::size_t rdata_off = 0;
        if (!skip_rr(packet, pos, t, c, ttl, rdata_off, rdlen)) {
            return false;
        }
    }

    bool has_edns = false;
    std::uint16_t edns_udp_size = 512;
    bool edns_do = false;
    for (std::uint16_t i = 0; i < arcount; ++i) {
        std::uint16_t t = 0;
        std::uint16_t c = 0;
        std::uint16_t rdlen = 0;
        std::uint32_t ttl = 0;
        std::size_t rdata_off = 0;
        if (!skip_rr(packet, pos, t, c, ttl, rdata_off, rdlen)) {
            break;
        }
        if (t == dns_type_opt) {
            has_edns = true;
            edns_udp_size = std::max<std::uint16_t>(c, 512);
            edns_do = (ttl & 0x00008000u) != 0;
        }
    }

    out.id_ = id;
    out.flags_ = flags;
    out.qname_ = std::move(qname);
    out.qtype_ = qtype;
    out.qclass_ = qclass;
    out.question_end_ = question_end;
    out.has_edns_ = has_edns;
    out.edns_udp_size_ = edns_udp_size;
    out.edns_do_ = edns_do;
    return true;
}

bool inspect_response(std::span<const std::uint8_t> packet, std::uint16_t expected_qtype, response_info& out) {
    if (packet.size() < 12) {
        return false;
    }
    response_info info;
    info.id_ = read_u16(packet.data());
    const std::uint16_t flags = read_u16(packet.data() + 2);
    info.is_response_ = (flags & 0x8000u) != 0;
    info.rcode_ = static_cast<std::uint8_t>(flags & 0x000Fu);
    info.qdcount_ = read_u16(packet.data() + 4);
    info.ancount_ = read_u16(packet.data() + 6);
    info.nscount_ = read_u16(packet.data() + 8);
    info.arcount_ = read_u16(packet.data() + 10);

    std::size_t pos = 12;
    for (std::uint16_t i = 0; i < info.qdcount_; ++i) {
        if (!read_dns_name(packet, pos, pos, nullptr) || pos + 4 > packet.size()) {
            return false;
        }
        pos += 4;
    }

    auto consider_ttl = [&](std::uint32_t ttl) {
        if (!info.has_ttl_ || ttl < info.min_ttl_) {
            info.min_ttl_ = ttl;
            info.has_ttl_ = true;
        }
    };

    for (std::uint16_t i = 0; i < info.ancount_; ++i) {
        std::uint16_t t = 0;
        std::uint16_t c = 0;
        std::uint16_t rdlen = 0;
        std::uint32_t ttl = 0;
        std::size_t rdata_off = 0;
        if (!skip_rr(packet, pos, t, c, ttl, rdata_off, rdlen)) {
            return false;
        }
        if (t != dns_type_opt) {
            consider_ttl(ttl);
        }
        if (t == dns_type_rrsig) {
            info.has_rrsig_ = true;
        }
        if (expected_qtype == 0 || t == expected_qtype) {
            info.has_wanted_answer_ = true;
        }
        if (t == dns_type_a && rdlen == 4) {
            info.ipv4_answers_.push_back(read_u32(packet.data() + rdata_off));
        }
    }

    for (std::uint16_t i = 0; i < info.nscount_; ++i) {
        std::uint16_t t = 0;
        std::uint16_t c = 0;
        std::uint16_t rdlen = 0;
        std::uint32_t ttl = 0;
        std::size_t rdata_off = 0;
        if (!skip_rr(packet, pos, t, c, ttl, rdata_off, rdlen)) {
            return false;
        }
        if (t != dns_type_opt) {
            consider_ttl(ttl);
        }
        if (t == dns_type_rrsig) {
            info.has_rrsig_ = true;
        }
    }

    for (std::uint16_t i = 0; i < info.arcount_; ++i) {
        std::uint16_t t = 0;
        std::uint16_t c = 0;
        std::uint16_t rdlen = 0;
        std::uint32_t ttl = 0;
        std::size_t rdata_off = 0;
        if (!skip_rr(packet, pos, t, c, ttl, rdata_off, rdlen)) {
            break;
        }
        if (t == dns_type_rrsig) {
            info.has_rrsig_ = true;
        }
    }

    out = std::move(info);
    return true;
}

std::vector<std::uint8_t> build_empty_reply(const parsed_query& query, std::span<const std::uint8_t> original_request, std::uint8_t rcode) {
    return build_synthetic_reply(query, original_request, rcode, false);
}

std::vector<std::uint8_t> build_truncated_reply(const parsed_query& query, std::span<const std::uint8_t> original_request, std::uint8_t rcode) {
    return build_synthetic_reply(query, original_request, rcode, true);
}

std::vector<std::uint8_t> build_query_packet(std::uint16_t id, std::string_view qname, std::uint16_t qtype, std::uint16_t qclass, bool edns_do, bool cd, std::uint16_t udp_size) {
    std::vector<std::uint8_t> pkt;
    pkt.reserve(64);

    std::uint16_t flags = 0x0100u;  // RD=1
    if (cd) {
        flags |= 0x0010u;
    }
    append_u16(pkt, id);
    append_u16(pkt, flags);
    append_u16(pkt, 1);
    append_u16(pkt, 0);
    append_u16(pkt, 0);
    append_u16(pkt, (edns_do || udp_size > 512) ? 1 : 0);

    while (!qname.empty() && qname.back() == '.') {
        qname.remove_suffix(1);
    }
    std::size_t start = 0;
    while (start < qname.size()) {
        std::size_t dot = qname.find('.', start);
        if (dot == std::string_view::npos) {
            dot = qname.size();
        }
        const std::size_t label_len = std::min<std::size_t>(dot - start, 63);
        pkt.push_back(static_cast<std::uint8_t>(label_len));
        for (std::size_t i = 0; i < label_len; ++i) {
            pkt.push_back(static_cast<std::uint8_t>(qname[start + i]));
        }
        start = dot + 1;
    }
    pkt.push_back(0x00);
    append_u16(pkt, qtype);
    append_u16(pkt, qclass);

    if (edns_do || udp_size > 512) {
        pkt.push_back(0x00);
        append_u16(pkt, dns_type_opt);
        append_u16(pkt, udp_size);
        append_u32(pkt, edns_do ? 0x00008000u : 0x00000000u);
        append_u16(pkt, 0);
    }
    return pkt;
}

bool rewrite_id_and_clamp_ttl(std::vector<std::uint8_t>& packet, std::uint16_t new_id, std::optional<std::uint32_t> max_ttl) {
    if (packet.size() < 12) {
        return false;
    }
    write_u16(packet.data(), new_id);
    if (!max_ttl.has_value()) {
        return true;
    }
    const std::uint32_t cap = *max_ttl;
    return mutate_non_opt_ttls(packet, [cap](std::uint32_t ttl) {
        return std::min(ttl, cap);
    });
}

bool decrement_ttl(std::vector<std::uint8_t>& packet, std::uint32_t elapsed_sec) {
    if (elapsed_sec == 0) {
        return true;
    }
    return mutate_non_opt_ttls(packet, [elapsed_sec](std::uint32_t ttl) -> std::uint32_t {
        if (ttl <= elapsed_sec) {
            return 1;
        }
        return ttl - elapsed_sec;
    });
}

void normalize_reply_flags(std::vector<std::uint8_t>& packet, bool client_rd) noexcept {
    if (packet.size() < 12) {
        return;
    }
    std::uint16_t flags = read_u16(packet.data() + 2);
    flags |= 0x8080u;  // QR=1, RA=1
    if (client_rd) {
        flags |= 0x0100u;
    } else {
        flags &= static_cast<std::uint16_t>(~0x0100u);
    }
    write_u16(packet.data() + 2, flags);
}

}  // namespace veladns
