#include <cstdint>
#include <string>

#include "config.hpp"
#include "test_harness.hpp"

VELADNS_TEST(config_parse_forward_endpoint) {
    std::string host;
    std::uint16_t port = 0;
    std::string err;

    ASSERT_TRUE(veladns::parse_forward_endpoint("172.16.0.10:5353", host, port, err));
    ASSERT_EQ(host, std::string("172.16.0.10"));
    ASSERT_EQ(port, static_cast<std::uint16_t>(5353));

    ASSERT_TRUE(veladns::parse_forward_endpoint("mihomo.internal", host, port, err));
    ASSERT_EQ(host, std::string("mihomo.internal"));
    ASSERT_EQ(port, static_cast<std::uint16_t>(53));

    ASSERT_FALSE(veladns::parse_forward_endpoint(":53", host, port, err));
    ASSERT_FALSE(veladns::parse_forward_endpoint("bad:notaport", host, port, err));
    ASSERT_FALSE(veladns::parse_forward_endpoint("bad:0", host, port, err));
    ASSERT_FALSE(veladns::parse_forward_endpoint("bad:65536", host, port, err));
    ASSERT_FALSE(veladns::parse_forward_endpoint("bad host:53", host, port, err));
    ASSERT_FALSE(veladns::parse_forward_endpoint("a:b:c", host, port, err));
}

VELADNS_TEST(config_parse_log_level) {
    veladns::log_level lvl = veladns::log_level::warn;
    ASSERT_TRUE(veladns::parse_log_level("debug", lvl));
    ASSERT_EQ(lvl, veladns::log_level::debug);
    ASSERT_TRUE(veladns::parse_log_level("info", lvl));
    ASSERT_EQ(lvl, veladns::log_level::info);
    ASSERT_TRUE(veladns::parse_log_level("warn", lvl));
    ASSERT_EQ(lvl, veladns::log_level::warn);
    ASSERT_TRUE(veladns::parse_log_level("error", lvl));
    ASSERT_EQ(lvl, veladns::log_level::error);
    ASSERT_FALSE(veladns::parse_log_level("verbose", lvl));
}

VELADNS_TEST(config_parse_ipv6_mode) {
    veladns::ipv6_mode mode = veladns::ipv6_mode::no;
    ASSERT_TRUE(veladns::parse_ipv6_mode("no", mode));
    ASSERT_EQ(mode, veladns::ipv6_mode::no);
    ASSERT_TRUE(veladns::parse_ipv6_mode("yes", mode));
    ASSERT_EQ(mode, veladns::ipv6_mode::yes);
    ASSERT_TRUE(veladns::parse_ipv6_mode("only6", mode));
    ASSERT_EQ(mode, veladns::ipv6_mode::only6);
    ASSERT_TRUE(veladns::parse_ipv6_mode("yes_only6", mode));
    ASSERT_EQ(mode, veladns::ipv6_mode::yes_only6);
    ASSERT_TRUE(veladns::parse_ipv6_mode("raw", mode));
    ASSERT_EQ(mode, veladns::ipv6_mode::raw);
    ASSERT_FALSE(veladns::parse_ipv6_mode("invalid", mode));
}
