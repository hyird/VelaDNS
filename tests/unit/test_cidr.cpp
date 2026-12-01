#include <cstdint>
#include <string>

#include "cidr_set.hpp"
#include "test_harness.hpp"

VELADNS_TEST(cidr_set_merge_and_lookup) {
    veladns::cidr_set set;
    std::string err;
    const char* text =
        "# comment\n"
        "1.0.1.0/24\n"
        "1.0.2.0/24\n"
        "1.0.3.0/24 # adjacent merge\n"
        "2001:250::/30\n"
        "2408:8000::/20\n"
        "114.114.114.114/32\n";
    ASSERT_TRUE(set.load_text(text, err));
    ASSERT_EQ(set.size(), static_cast<std::size_t>(2));

    std::uint32_t ip = 0;
    ASSERT_TRUE(veladns::cidr_set::parse_ipv4("1.0.1.1", ip));
    ASSERT_TRUE(set.contains(ip));
    ASSERT_TRUE(veladns::cidr_set::parse_ipv4("1.0.3.255", ip));
    ASSERT_TRUE(set.contains(ip));
    ASSERT_TRUE(veladns::cidr_set::parse_ipv4("1.0.4.0", ip));
    ASSERT_FALSE(set.contains(ip));
    ASSERT_TRUE(veladns::cidr_set::parse_ipv4("114.114.114.114", ip));
    ASSERT_TRUE(set.contains(ip));
    ASSERT_TRUE(veladns::cidr_set::parse_ipv4("8.8.8.8", ip));
    ASSERT_FALSE(set.contains(ip));
}

VELADNS_TEST(cidr_set_rejects_invalid) {
    std::uint32_t ip = 0;
    ASSERT_FALSE(veladns::cidr_set::parse_ipv4("01.2.3.4", ip));
    ASSERT_FALSE(veladns::cidr_set::parse_ipv4("256.0.0.1", ip));
    ASSERT_FALSE(veladns::cidr_set::parse_ipv4("1.2.3", ip));

    veladns::cidr_set set;
    std::string err;
    ASSERT_FALSE(set.load_text("1.2.3.4/33\n", err));
    ASSERT_FALSE(set.load_text("2001:250::/129\n", err));
    ASSERT_FALSE(set.load_text("2001:zzz::/32\n", err));
}
