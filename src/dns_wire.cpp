#include "dns_wire.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <utility>

namespace veladns {

namespace {

constexpr int max_name_jumps = 16;
constexpr std::size_t max_dns_name_length = 255;
constexpr std::size_t max_dns_message_size = 65535;
constexpr std::size_t opt_rr_size = 11;
constexpr std::size_t compressed_rr_header_size = 12;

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

// A null buffer measures the exact wire length without allocating RDATA.
std::size_t encode_dns_name(std::string_view name, std::vector<std::uint8_t>* buf) {
    std::size_t size = 1;  // Root label
    while (!name.empty() && name.back() == '.') {
        name.remove_suffix(1);
    }
    std::size_t start = 0;
    while (start < name.size()) {
        std::size_t dot = name.find('.', start);
        if (dot == std::string_view::npos) {
            dot = name.size();
        }
        const std::size_t label_len = std::min<std::size_t>(dot - start, 63);
        if (label_len > 0) {
            size += 1 + label_len;
            if (buf != nullptr) {
                buf->push_back(static_cast<std::uint8_t>(label_len));
                for (std::size_t i = 0; i < label_len; ++i) {
                    buf->push_back(static_cast<std::uint8_t>(name[start + i]));
                }
            }
        }
        start = dot + 1;
    }
    if (buf != nullptr) {
        buf->push_back(0x00);
    }
    return size;
}

void append_opt_rr(std::vector<std::uint8_t>& pkt, bool edns_do, std::uint16_t udp_size) {
    pkt.push_back(0x00);
    append_u16(pkt, dns_type_opt);
    append_u16(pkt, udp_size);
    append_u32(pkt, edns_do ? 0x00008000u : 0x00000000u);
    append_u16(pkt, 0);
}

std::vector<std::uint8_t> build_synthetic_reply(const parsed_query& query, std::span<const std::uint8_t> original_request, std::uint8_t rcode, bool truncated, bool ad = false, std::uint16_t ancount = 0) {
    std::vector<std::uint8_t> reply;
    const std::size_t q_len = (query.question_end_ > 12 && query.question_end_ <= original_request.size()) ? (query.question_end_ - 12) : 0;
    reply.reserve(12 + q_len + (query.has_edns_ ? opt_rr_size : 0));

    std::uint16_t flags = static_cast<std::uint16_t>(0x8080u | (query.rd() ? 0x0100u : 0x0000u) | (ad ? 0x0020u : 0x0000u) | static_cast<std::uint16_t>(rcode & 0x0Fu));
    if (truncated) {
        flags |= 0x0200u;  // TC=1
    }
    append_u16(reply, query.id_);
    append_u16(reply, flags);
    append_u16(reply, q_len > 0 ? 1 : 0);
    append_u16(reply, q_len > 0 ? ancount : 0);
    append_u16(reply, 0);
    append_u16(reply, query.has_edns_ ? 1 : 0);

    if (q_len > 0) {
        reply.insert(reply.end(), original_request.begin() + 12, original_request.begin() + static_cast<std::ptrdiff_t>(query.question_end_));
    }
    if (query.has_edns_) {
        append_opt_rr(reply, query.edns_do_, 1232);
    }
    return reply;
}

template <std::size_t AddrLen>
std::vector<std::uint8_t> build_addr_reply(
    const parsed_query& query,
    std::span<const std::uint8_t> original_request,
    std::uint16_t rr_type,
    std::span<const std::array<std::uint8_t, AddrLen>> addrs,
    std::uint32_t ttl,
    bool ad) {
    const std::size_t q_len = (query.question_end_ > 12 && query.question_end_ <= original_request.size()) ? (query.question_end_ - 12) : 0;
    if (q_len == 0 || addrs.empty()) {
        return build_synthetic_reply(query, original_request, dns_rcode_noerror, false, ad, 0);
    }
    const std::size_t count = addrs.size();
    const std::size_t base_size = query.question_end_ + (query.has_edns_ ? opt_rr_size : 0);
    constexpr std::size_t rr_size = compressed_rr_header_size + AddrLen;
    if (count > (max_dns_message_size - base_size) / rr_size) {
        return build_empty_reply(query, original_request, dns_rcode_servfail);
    }
    std::vector<std::uint8_t> reply;
    reply.reserve(base_size + count * rr_size);

    const std::uint16_t flags = static_cast<std::uint16_t>(0x8080u | (query.rd() ? 0x0100u : 0x0000u) | (ad ? 0x0020u : 0x0000u));
    append_u16(reply, query.id_);
    append_u16(reply, flags);
    append_u16(reply, 1);
    append_u16(reply, static_cast<std::uint16_t>(count));
    append_u16(reply, 0);
    append_u16(reply, query.has_edns_ ? 1 : 0);

    reply.insert(reply.end(), original_request.begin() + 12, original_request.begin() + static_cast<std::ptrdiff_t>(query.question_end_));

    for (std::size_t i = 0; i < count; ++i) {
        append_u16(reply, 0xC00Cu);  // Compression pointer to question QNAME at offset 12
        append_u16(reply, rr_type);
        append_u16(reply, dns_class_in);
        append_u32(reply, ttl);
        append_u16(reply, static_cast<std::uint16_t>(AddrLen));
        reply.insert(reply.end(), addrs[i].begin(), addrs[i].end());
    }
    if (query.has_edns_) {
        append_opt_rr(reply, query.edns_do_, 1232);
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
    info.ad_ = (flags & 0x0020u) != 0;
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

std::vector<std::uint8_t> build_a_reply(const parsed_query& query, std::span<const std::uint8_t> original_request, std::span<const std::array<std::uint8_t, 4>> addrs, std::uint32_t ttl, bool ad) {
    return build_addr_reply<4>(query, original_request, dns_type_a, addrs, ttl, ad);
}

std::vector<std::uint8_t> build_aaaa_reply(const parsed_query& query, std::span<const std::uint8_t> original_request, std::span<const std::array<std::uint8_t, 16>> addrs, std::uint32_t ttl, bool ad) {
    return build_addr_reply<16>(query, original_request, dns_type_aaaa, addrs, ttl, ad);
}

std::vector<std::uint8_t> build_ptr_reply(const parsed_query& query, std::span<const std::uint8_t> original_request, std::span<const std::string> hostnames, std::uint32_t ttl) {
    const std::size_t q_len = (query.question_end_ > 12 && query.question_end_ <= original_request.size()) ? (query.question_end_ - 12) : 0;
    if (q_len == 0 || hostnames.empty()) {
        return build_synthetic_reply(query, original_request, dns_rcode_noerror, false);
    }
    std::size_t reply_size = query.question_end_ + (query.has_edns_ ? opt_rr_size : 0);
    for (const auto& hostname : hostnames) {
        const std::size_t rr_size = compressed_rr_header_size + encode_dns_name(hostname, nullptr);
        if (rr_size > max_dns_message_size - reply_size) {
            return build_empty_reply(query, original_request, dns_rcode_servfail);
        }
        reply_size += rr_size;
    }
    std::vector<std::uint8_t> reply;
    reply.reserve(reply_size);

    const std::uint16_t flags = static_cast<std::uint16_t>(0x8080u | (query.rd() ? 0x0100u : 0x0000u));
    append_u16(reply, query.id_);
    append_u16(reply, flags);
    append_u16(reply, 1);
    append_u16(reply, static_cast<std::uint16_t>(hostnames.size()));
    append_u16(reply, 0);
    append_u16(reply, query.has_edns_ ? 1 : 0);

    reply.insert(reply.end(), original_request.begin() + 12, original_request.begin() + static_cast<std::ptrdiff_t>(query.question_end_));

    for (const auto& hostname : hostnames) {
        append_u16(reply, 0xC00Cu);
        append_u16(reply, dns_type_ptr);
        append_u16(reply, dns_class_in);
        append_u32(reply, ttl);
        const std::size_t rdlen_off = reply.size();
        append_u16(reply, 0);
        const std::size_t rdlen = encode_dns_name(hostname, &reply);
        write_u16(reply.data() + rdlen_off, static_cast<std::uint16_t>(rdlen));
    }
    if (query.has_edns_) {
        append_opt_rr(reply, query.edns_do_, 1232);
    }
    return reply;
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

    encode_dns_name(qname, &pkt);
    append_u16(pkt, qtype);
    append_u16(pkt, qclass);

    if (edns_do || udp_size > 512) {
        append_opt_rr(pkt, edns_do, udp_size);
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

void shuffle_response_answers(std::vector<std::uint8_t>& packet, const parsed_query& query, std::span<const std::uint8_t> original_request, shuffle_mode mode, std::mt19937_64& rng) {
    if (mode == shuffle_mode::no || (query.qtype_ != dns_type_a && query.qtype_ != dns_type_aaaa) || packet.size() < 12) {
        return;
    }
    const std::uint16_t flags = read_u16(packet.data() + 2);
    const bool is_response = (flags & 0x8000u) != 0;
    const std::uint8_t rcode = static_cast<std::uint8_t>(flags & 0x000Fu);
    const bool ad = (flags & 0x0020u) != 0;
    const std::uint16_t qdcount = read_u16(packet.data() + 4);
    const std::uint16_t ancount = read_u16(packet.data() + 6);
    if (!is_response || (flags & 0x0200u) != 0 || rcode != dns_rcode_noerror || ancount == 0) {
        return;
    }

    std::size_t pos = 12;
    for (std::uint16_t i = 0; i < qdcount; ++i) {
        if (!read_dns_name(packet, pos, pos, nullptr) || pos + 4 > packet.size()) {
            return;
        }
        pos += 4;
    }

    struct target_rr final {
        std::size_t rdata_off_{0};
        std::string owner_{};
    };

    std::vector<target_rr> targets;
    std::vector<std::array<std::uint8_t, 4>> a_addrs;
    std::vector<std::array<std::uint8_t, 16>> aaaa_addrs;
    bool has_rrsig = false;
    std::uint32_t min_ttl = UINT32_MAX;

    const std::uint16_t expected_rdlen = (query.qtype_ == dns_type_a) ? 4 : 16;
    for (std::uint16_t i = 0; i < ancount; ++i) {
        std::string owner;
        std::size_t next = 0;
        if (!read_dns_name(packet, pos, next, &owner) || next + 10 > packet.size()) {
            return;
        }
        const std::uint16_t t = read_u16(packet.data() + next);
        const std::uint16_t rclass = read_u16(packet.data() + next + 2);
        const std::uint32_t ttl = read_u32(packet.data() + next + 4);
        const std::uint16_t rdlen = read_u16(packet.data() + next + 8);
        const std::size_t rdata_off = next + 10;
        if (rdata_off + rdlen > packet.size()) {
            return;
        }
        pos = rdata_off + rdlen;

        if (t == dns_type_rrsig) {
            has_rrsig = true;
        }
        if (t == dns_type_cname && rclass == dns_class_in) {
            min_ttl = std::min(min_ttl, ttl);
        }
        if (t == query.qtype_ && rclass == dns_class_in && rdlen == expected_rdlen) {
            min_ttl = std::min(min_ttl, ttl);
            targets.push_back(target_rr{rdata_off, std::move(owner)});
            if (query.qtype_ == dns_type_a) {
                std::array<std::uint8_t, 4> addr{};
                std::memcpy(addr.data(), packet.data() + rdata_off, 4);
                a_addrs.push_back(addr);
            } else {
                std::array<std::uint8_t, 16> addr{};
                std::memcpy(addr.data(), packet.data() + rdata_off, 16);
                aaaa_addrs.push_back(addr);
            }
        }
    }

    if (targets.empty()) {
        return;
    }

    bool same_owner = true;
    for (std::size_t i = 1; i < targets.size(); ++i) {
        if (targets[i].owner_ != targets[0].owner_) {
            same_owner = false;
            break;
        }
    }
    if (!same_owner) {
        return;
    }

    if (mode == shuffle_mode::lite && !query.edns_do_ && !has_rrsig) {
        if (query.qtype_ == dns_type_a) {
            if (a_addrs.size() >= 2) {
                std::shuffle(a_addrs.begin(), a_addrs.end(), rng);
            }
            packet = build_a_reply(query, original_request, a_addrs, min_ttl, ad);
        } else {
            if (aaaa_addrs.size() >= 2) {
                std::shuffle(aaaa_addrs.begin(), aaaa_addrs.end(), rng);
            }
            packet = build_aaaa_reply(query, original_request, aaaa_addrs, min_ttl, ad);
        }
        return;
    }

    if (targets.size() < 2) {
        return;
    }

    if (query.qtype_ == dns_type_a) {
        std::shuffle(a_addrs.begin(), a_addrs.end(), rng);
        for (std::size_t i = 0; i < targets.size(); ++i) {
            std::memcpy(packet.data() + targets[i].rdata_off_, a_addrs[i].data(), 4);
        }
    } else {
        std::shuffle(aaaa_addrs.begin(), aaaa_addrs.end(), rng);
        for (std::size_t i = 0; i < targets.size(); ++i) {
            std::memcpy(packet.data() + targets[i].rdata_off_, aaaa_addrs[i].data(), 16);
        }
    }
}

}  // namespace veladns
