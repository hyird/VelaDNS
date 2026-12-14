#include <array>
#include <cstdint>
#include <optional>
#include <random>
#include <set>
#include <string>
#include <vector>

#include "dns_wire.hpp"
#include "test_harness.hpp"

namespace {

std::vector<std::uint8_t> build_mock_a_reply(std::uint16_t id, std::string_view qname, std::uint32_t ttl, std::uint8_t a, std::uint8_t b, std::uint8_t c, std::uint8_t d) {
    auto pkt = veladns::build_query_packet(id, qname, veladns::dns_type_a, veladns::dns_class_in, false, false, 512);
    pkt[2] = 0x81;  // QR=1, RD=1
    pkt[3] = 0x80;  // RA=1, NOERROR
    pkt[6] = 0x00;
    pkt[7] = 0x01;  // ANCOUNT=1
    // Name pointer to offset 12 (0xC00C)
    pkt.push_back(0xC0);
    pkt.push_back(0x0C);
    // TYPE A, CLASS IN
    pkt.push_back(0x00);
    pkt.push_back(0x01);
    pkt.push_back(0x00);
    pkt.push_back(0x01);
    // TTL
    pkt.push_back(static_cast<std::uint8_t>((ttl >> 24) & 0xFFu));
    pkt.push_back(static_cast<std::uint8_t>((ttl >> 16) & 0xFFu));
    pkt.push_back(static_cast<std::uint8_t>((ttl >> 8) & 0xFFu));
    pkt.push_back(static_cast<std::uint8_t>(ttl & 0xFFu));
    // RDLEN=4 + IPv4
    pkt.push_back(0x00);
    pkt.push_back(0x04);
    pkt.push_back(a);
    pkt.push_back(b);
    pkt.push_back(c);
    pkt.push_back(d);
    return pkt;
}

std::vector<std::uint8_t> build_cname_multi_a_reply(std::uint16_t id, bool with_rrsig, bool edns_do, std::uint8_t cname_ttl = 120, std::optional<std::uint8_t> first_hop_ttl = std::nullopt) {
    auto q = veladns::build_query_packet(id, "www.cdn.example", veladns::dns_type_a, veladns::dns_class_in, edns_do, false, 1232);
    veladns::parsed_query pq;
    ASSERT_TRUE(veladns::parse_query(q, pq));

    std::vector<std::uint8_t> pkt = q;
    pkt.resize(pq.question_end_);
    pkt[2] = 0x81;
    pkt[3] = 0xA0;  // RA=1, AD=1, NOERROR
    pkt[6] = 0x00;
    pkt[7] = with_rrsig ? 0x04 : 0x03;  // ANCOUNT: CNAME + 2*A (+ optional RRSIG)
    pkt[8] = 0x00;
    pkt[9] = 0x01;  // NSCOUNT=1 (extra section stripped by SHUFFLE=lite)
    pkt[10] = 0x00;
    pkt[11] = 0x00;

    std::uint8_t owner_off = 0x0C;
    if (first_hop_ttl) {
        // www.cdn.example -> mid.cdn.example
        ++pkt[7];
        owner_off = static_cast<std::uint8_t>(pkt.size() + 12);
        pkt.insert(pkt.end(), {0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, *first_hop_ttl, 0, 6, 3, 'm', 'i', 'd', 0xC0, 0x10});
    }

    // CNAME to edge.cdn.example
    const std::size_t cname_target_off = pkt.size() + 12;
    const std::vector<std::uint8_t> cname_wire = {4, 'e', 'd', 'g', 'e', 3, 'c', 'd', 'n', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0};
    pkt.insert(pkt.end(), {0xC0, owner_off, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x00, cname_ttl, 0x00, static_cast<std::uint8_t>(cname_wire.size())});
    pkt.insert(pkt.end(), cname_wire.begin(), cname_wire.end());

    const std::uint8_t ptr_hi = static_cast<std::uint8_t>(0xC0u | ((cname_target_off >> 8) & 0x3Fu));
    const std::uint8_t ptr_lo = static_cast<std::uint8_t>(cname_target_off & 0xFFu);

    // 2) A: edge.cdn.example -> 1.1.1.1 (TTL 60)
    pkt.insert(pkt.end(), {ptr_hi, ptr_lo, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 1, 1, 1});
    // 3) A: edge.cdn.example -> 2.2.2.2 (TTL 90)
    pkt.insert(pkt.end(), {ptr_hi, ptr_lo, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x5A, 0x00, 0x04, 2, 2, 2, 2});

    if (with_rrsig) {
        // 4) RRSIG dummy record (4 bytes RDATA)
        pkt.insert(pkt.end(), {ptr_hi, ptr_lo, 0x00, 0x2E, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 0xAA, 0xBB, 0xCC, 0xDD});
    }

    // Authority NS record: example -> ns1.example
    pkt.insert(pkt.end(), {ptr_hi, ptr_lo, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2C, 0x00, 0x02, ptr_hi, ptr_lo});
    return pkt;
}

}  // namespace

VELADNS_TEST(dns_wire_parse_and_build_empty) {
    const auto qpkt = veladns::build_query_packet(0xABCD, "Example.COM.", veladns::dns_type_aaaa, veladns::dns_class_in, true, false, 1232);
    veladns::parsed_query pq;
    ASSERT_TRUE(veladns::parse_query(qpkt, pq));
    ASSERT_EQ(pq.id_, static_cast<std::uint16_t>(0xABCD));
    ASSERT_EQ(pq.qname_, std::string("example.com"));
    ASSERT_EQ(pq.qtype_, veladns::dns_type_aaaa);
    ASSERT_TRUE(pq.has_edns_);
    ASSERT_TRUE(pq.edns_do_);
    ASSERT_EQ(pq.edns_udp_size_, static_cast<std::uint16_t>(1232));

    const auto empty = veladns::build_empty_reply(pq, qpkt, veladns::dns_rcode_nxdomain);
    veladns::response_info info;
    ASSERT_TRUE(veladns::inspect_response(empty, veladns::dns_type_aaaa, info));
    ASSERT_TRUE(info.is_response_);
    ASSERT_EQ(info.id_, static_cast<std::uint16_t>(0xABCD));
    ASSERT_EQ(info.rcode_, veladns::dns_rcode_nxdomain);
    ASSERT_EQ(info.ancount_, static_cast<std::uint16_t>(0));
    ASSERT_EQ(info.arcount_, static_cast<std::uint16_t>(1));

    const auto trunc = veladns::build_truncated_reply(pq, qpkt, veladns::dns_rcode_noerror);
    ASSERT_TRUE((trunc[2] & 0x02u) != 0);
}

VELADNS_TEST(dns_wire_static_a_aaaa_ptr_builders) {
    const auto q_a = veladns::build_query_packet(0x1001, "nas.lan", veladns::dns_type_a);
    veladns::parsed_query pq_a;
    ASSERT_TRUE(veladns::parse_query(q_a, pq_a));
    const std::vector<std::array<std::uint8_t, 4>> v4s = {{{192, 168, 1, 10}}, {{192, 168, 1, 11}}};
    const auto rep_a = veladns::build_a_reply(pq_a, q_a, v4s, 60, true);
    veladns::response_info info_a;
    ASSERT_TRUE(veladns::inspect_response(rep_a, veladns::dns_type_a, info_a));
    ASSERT_TRUE(info_a.ad_);
    ASSERT_EQ(info_a.ancount_, static_cast<std::uint16_t>(2));
    ASSERT_EQ(info_a.ipv4_answers_.size(), static_cast<std::size_t>(2));
    ASSERT_EQ(info_a.min_ttl_, 60u);

    const auto q_v6 = veladns::build_query_packet(0x1002, "nas.lan", veladns::dns_type_aaaa);
    veladns::parsed_query pq_v6;
    ASSERT_TRUE(veladns::parse_query(q_v6, pq_v6));
    const std::vector<std::array<std::uint8_t, 16>> v6s = {{0xFD, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10}};
    const auto rep_v6 = veladns::build_aaaa_reply(pq_v6, q_v6, v6s, 60);
    veladns::response_info info_v6;
    ASSERT_TRUE(veladns::inspect_response(rep_v6, veladns::dns_type_aaaa, info_v6));
    ASSERT_FALSE(info_v6.ad_);
    ASSERT_EQ(info_v6.ancount_, static_cast<std::uint16_t>(1));
    ASSERT_TRUE(info_v6.has_wanted_answer_);

    const auto q_ptr = veladns::build_query_packet(0x1003, "10.1.168.192.in-addr.arpa", veladns::dns_type_ptr);
    veladns::parsed_query pq_ptr;
    ASSERT_TRUE(veladns::parse_query(q_ptr, pq_ptr));
    const std::vector<std::string> ptr_names = {"nas.lan", "nas.home.arpa"};
    const auto rep_ptr = veladns::build_ptr_reply(pq_ptr, q_ptr, ptr_names, 60);
    veladns::response_info info_ptr;
    ASSERT_TRUE(veladns::inspect_response(rep_ptr, veladns::dns_type_ptr, info_ptr));
    ASSERT_EQ(info_ptr.ancount_, static_cast<std::uint16_t>(2));
    ASSERT_TRUE(info_ptr.has_wanted_answer_);
}

VELADNS_TEST(dns_wire_static_reply_size_limit) {
    // A 127-byte base leaves 65408 bytes, divisible by both 16 and 28.
    const std::vector<std::array<std::uint8_t, 4>> v4s(65408 / 16);
    const std::vector<std::array<std::uint8_t, 16>> v6s(65408 / 28);
    const std::vector<std::string> names(v6s.size(), "ab.example.lan.");  // 16 wire bytes
    for (const auto type : {veladns::dns_type_a, veladns::dns_type_aaaa, veladns::dns_type_ptr}) {
        for (const bool edns : {false, true}) {
            for (const std::size_t extra : {0u, 1u}) {
                const std::string name = std::string(60, 'x') + "." + std::string((edns ? 37u : 48u) + extra, 'y');
                const auto q = veladns::build_query_packet(0x1004, name, type, veladns::dns_class_in, edns, false, edns ? 1232 : 512);
                veladns::parsed_query pq;
                ASSERT_TRUE(veladns::parse_query(q, pq));
                std::vector<std::uint8_t> reply;
                if (type == veladns::dns_type_a) {
                    reply = veladns::build_a_reply(pq, q, v4s, 60);
                } else if (type == veladns::dns_type_aaaa) {
                    reply = veladns::build_aaaa_reply(pq, q, v6s, 60);
                } else {
                    reply = veladns::build_ptr_reply(pq, q, names, 60);
                }

                veladns::response_info info;
                ASSERT_TRUE(veladns::inspect_response(reply, type, info));
                ASSERT_EQ(info.id_, pq.id_);
                ASSERT_EQ(info.arcount_, edns ? 1u : 0u);
                if (extra == 0) {
                    ASSERT_EQ(reply.size(), 65535u);
                    ASSERT_EQ(info.rcode_, veladns::dns_rcode_noerror);
                    ASSERT_EQ(info.ancount_, type == veladns::dns_type_a ? v4s.size() : v6s.size());
                    ASSERT_TRUE(info.has_wanted_answer_);
                } else {
                    ASSERT_EQ(info.rcode_, veladns::dns_rcode_servfail);
                    ASSERT_EQ(info.ancount_, 0u);
                    ASSERT_TRUE(reply == veladns::build_empty_reply(pq, q, veladns::dns_rcode_servfail));
                }
            }
        }
    }
}

VELADNS_TEST(dns_wire_lite_respects_alias_chain_ttl) {
    const auto q = veladns::build_query_packet(0x2005, "www.cdn.example", veladns::dns_type_a);
    veladns::parsed_query pq;
    ASSERT_TRUE(veladns::parse_query(q, pq));
    std::mt19937_64 rng(42);
    const auto check = [&](std::uint8_t first, std::uint8_t second, std::uint32_t expected) {
        auto pkt = build_cname_multi_a_reply(pq.id_, false, false, second, first);
        veladns::shuffle_response_answers(pkt, pq, q, veladns::shuffle_mode::lite, rng);
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(pkt, pq.qtype_, info));
        ASSERT_EQ(info.ancount_, 2u);
        ASSERT_EQ(info.ipv4_answers_.size(), 2u);
        ASSERT_EQ(info.min_ttl_, expected);
    };
    check(7, 120, 7);
    check(120, 3, 3);
    check(0, 120, 0);
    check(120, 90, 60);
}

VELADNS_TEST(dns_wire_lite_preserves_truncated_reply_with_addresses) {
    const auto q = veladns::build_query_packet(0x2006, "www.cdn.example", veladns::dns_type_a);
    veladns::parsed_query pq;
    ASSERT_TRUE(veladns::parse_query(q, pq));
    auto pkt = build_cname_multi_a_reply(pq.id_, false, false);
    pkt[2] |= 0x02u;
    const auto original = pkt;
    std::mt19937_64 rng(42);
    veladns::shuffle_response_answers(pkt, pq, q, veladns::shuffle_mode::lite, rng);
    ASSERT_TRUE(pkt == original);
}

VELADNS_TEST(dns_wire_shuffle_modes) {
    std::mt19937_64 rng(42);

    // SHUFFLE=no leaves packet completely unchanged.
    {
        const auto q = veladns::build_query_packet(0x2001, "www.cdn.example", veladns::dns_type_a);
        veladns::parsed_query pq;
        ASSERT_TRUE(veladns::parse_query(q, pq));
        auto pkt = build_cname_multi_a_reply(0x2001, false, false);
        const auto orig = pkt;
        veladns::shuffle_response_answers(pkt, pq, q, veladns::shuffle_mode::no, rng);
        ASSERT_TRUE(pkt == orig);
    }

    // SHUFFLE=yes preserves packet size, CNAME, and authority sections while reordering A answers.
    {
        const auto q = veladns::build_query_packet(0x2002, "www.cdn.example", veladns::dns_type_a);
        veladns::parsed_query pq;
        ASSERT_TRUE(veladns::parse_query(q, pq));
        const auto orig = build_cname_multi_a_reply(0x2002, false, false);
        bool saw_reordered = false;
        for (int i = 0; i < 16; ++i) {
            auto pkt = orig;
            veladns::shuffle_response_answers(pkt, pq, q, veladns::shuffle_mode::yes, rng);
            ASSERT_EQ(pkt.size(), orig.size());
            veladns::response_info info;
            ASSERT_TRUE(veladns::inspect_response(pkt, veladns::dns_type_a, info));
            ASSERT_EQ(info.ancount_, static_cast<std::uint16_t>(3));
            ASSERT_EQ(info.nscount_, static_cast<std::uint16_t>(1));
            ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(2));
            const std::set<std::uint32_t> ips(info.ipv4_answers_.begin(), info.ipv4_answers_.end());
            ASSERT_TRUE(ips.contains(0x01010101u) && ips.contains(0x02020202u));
            if (info.ipv4_answers_[0] == 0x02020202u) {
                saw_reordered = true;
            }
        }
        ASSERT_TRUE(saw_reordered);
    }

    // SHUFFLE=lite flattens CNAME and strips authority/additional when DO=0 and no RRSIG.
    {
        const auto q = veladns::build_query_packet(0x2003, "www.cdn.example", veladns::dns_type_a, veladns::dns_class_in, false, false, 1232);
        veladns::parsed_query pq;
        ASSERT_TRUE(veladns::parse_query(q, pq));
        auto pkt = build_cname_multi_a_reply(0x2003, false, false);
        veladns::shuffle_response_answers(pkt, pq, q, veladns::shuffle_mode::lite, rng);
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(pkt, veladns::dns_type_a, info));
        ASSERT_TRUE(info.ad_);
        ASSERT_EQ(info.ancount_, static_cast<std::uint16_t>(2));
        ASSERT_EQ(info.nscount_, static_cast<std::uint16_t>(0));
        ASSERT_EQ(info.min_ttl_, 60u);
        ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(2));
    }

    // SHUFFLE=lite preserves RRSIG and extra sections when DO=1.
    {
        const auto q = veladns::build_query_packet(0x2004, "www.cdn.example", veladns::dns_type_a, veladns::dns_class_in, true, false, 1232);
        veladns::parsed_query pq;
        ASSERT_TRUE(veladns::parse_query(q, pq));
        auto pkt = build_cname_multi_a_reply(0x2004, true, true);
        const std::size_t orig_size = pkt.size();
        veladns::shuffle_response_answers(pkt, pq, q, veladns::shuffle_mode::lite, rng);
        ASSERT_EQ(pkt.size(), orig_size);
        veladns::response_info info;
        ASSERT_TRUE(veladns::inspect_response(pkt, veladns::dns_type_a, info));
        ASSERT_TRUE(info.has_rrsig_);
        ASSERT_EQ(info.ancount_, static_cast<std::uint16_t>(4));
        ASSERT_EQ(info.nscount_, static_cast<std::uint16_t>(1));
    }
}

VELADNS_TEST(dns_wire_rejects_malformed_and_compression_loop) {
    veladns::parsed_query pq;
    std::vector<std::uint8_t> short_pkt(8, 0);
    ASSERT_FALSE(veladns::parse_query(short_pkt, pq));

    // Compression pointer pointing to itself at offset 12 -> must fail safely.
    std::vector<std::uint8_t> loop_pkt = {
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01
    };
    ASSERT_FALSE(veladns::parse_query(loop_pkt, pq));
}

VELADNS_TEST(dns_wire_ttl_clamp_and_decrement) {
    auto pkt = build_mock_a_reply(0x1111, "www.google.com.", 300, 142, 250, 190, 4);
    veladns::response_info info;
    ASSERT_TRUE(veladns::inspect_response(pkt, veladns::dns_type_a, info));
    ASSERT_TRUE(info.has_wanted_answer_);
    ASSERT_EQ(info.ipv4_answers_.size(), static_cast<std::size_t>(1));
    ASSERT_EQ(info.ipv4_answers_[0], 0x8EFABE04u);
    ASSERT_EQ(info.min_ttl_, 300u);

    ASSERT_TRUE(veladns::rewrite_id_and_clamp_ttl(pkt, 0x2222, 5u));
    ASSERT_TRUE(veladns::inspect_response(pkt, veladns::dns_type_a, info));
    ASSERT_EQ(info.id_, static_cast<std::uint16_t>(0x2222));
    ASSERT_EQ(info.min_ttl_, 5u);

    ASSERT_TRUE(veladns::decrement_ttl(pkt, 10u));
    ASSERT_TRUE(veladns::inspect_response(pkt, veladns::dns_type_a, info));
    ASSERT_EQ(info.min_ttl_, 1u);
}
