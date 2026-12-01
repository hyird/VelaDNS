#include <cstdint>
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
