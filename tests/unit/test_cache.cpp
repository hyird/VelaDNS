#include <chrono>
#include <cstdint>
#include <vector>

#include "dns_wire.hpp"
#include "lru_cache.hpp"
#include "test_harness.hpp"

VELADNS_TEST(lru_cache_ttl_and_eviction) {
    veladns::dns_lru_cache cache(2);
    const auto t0 = veladns::dns_lru_cache::clock_type::now();

    auto pkt1 = veladns::build_query_packet(1, "a.example", veladns::dns_type_a, veladns::dns_class_in, false, false, 512);
    pkt1[2] = 0x81;
    pkt1[3] = 0x80;
    pkt1[7] = 1;
    pkt1.insert(pkt1.end(), {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C, 0x00, 0x04, 1, 2, 3, 4});

    const veladns::dns_lru_cache::key k1{"a.example", veladns::dns_type_a, veladns::dns_class_in};
    const veladns::dns_lru_cache::key k2{"b.example", veladns::dns_type_a, veladns::dns_class_in};
    const veladns::dns_lru_cache::key k3{"c.example", veladns::dns_type_a, veladns::dns_class_in};

    cache.put(k1, pkt1, 60, t0);
    cache.put(k2, pkt1, 60, t0);

    // Hit k1 at t0+15s -> decrements TTL from 60 to 45 and refreshes recency.
    auto got = cache.get(k1, t0 + std::chrono::seconds(15));
    ASSERT_TRUE(got.has_value());
    veladns::response_info info;
    ASSERT_TRUE(veladns::inspect_response(*got, veladns::dns_type_a, info));
    ASSERT_EQ(info.min_ttl_, 45u);

    // Insert k3 -> evicts LRU k2, keeps k1.
    cache.put(k3, pkt1, 60, t0 + std::chrono::seconds(16));
    ASSERT_EQ(cache.size(), static_cast<std::size_t>(2));
    ASSERT_FALSE(cache.get(k2, t0 + std::chrono::seconds(16)).has_value());
    ASSERT_TRUE(cache.get(k1, t0 + std::chrono::seconds(16)).has_value());

    // Expire k1 at t0+61s.
    ASSERT_FALSE(cache.get(k1, t0 + std::chrono::seconds(61)).has_value());
}

VELADNS_TEST(lru_cache_prefetch_threshold) {
    veladns::dns_lru_cache cache(4);
    const auto t0 = veladns::dns_lru_cache::clock_type::now();

    auto pkt = veladns::build_query_packet(1, "prefetch.example", veladns::dns_type_a, veladns::dns_class_in, false, false, 512);
    pkt[2] = 0x81;
    pkt[3] = 0x80;
    pkt[7] = 1;
    pkt.insert(pkt.end(), {0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x64, 0x00, 0x04, 1, 2, 3, 4});

    const veladns::dns_lru_cache::key k{"prefetch.example", veladns::dns_type_a, veladns::dns_class_in};
    cache.put(k, pkt, 100, t0);

    bool needs_prefetch = false;
    // At t0+50s (50% remaining): no prefetch.
    ASSERT_TRUE(cache.get_with_prefetch(k, needs_prefetch, t0 + std::chrono::seconds(50)).has_value());
    ASSERT_FALSE(needs_prefetch);

    // At t0+92s (8% remaining <= 10%): triggers prefetch once.
    ASSERT_TRUE(cache.get_with_prefetch(k, needs_prefetch, t0 + std::chrono::seconds(92)).has_value());
    ASSERT_TRUE(needs_prefetch);

    // Subsequent hit at t0+93s does not re-trigger prefetch.
    ASSERT_TRUE(cache.get_with_prefetch(k, needs_prefetch, t0 + std::chrono::seconds(93)).has_value());
    ASSERT_FALSE(needs_prefetch);

    // Updating entry resets prefetch state.
    cache.put(k, pkt, 100, t0 + std::chrono::seconds(93));
    ASSERT_TRUE(cache.get_with_prefetch(k, needs_prefetch, t0 + std::chrono::seconds(185)).has_value());
    ASSERT_TRUE(needs_prefetch);
}
