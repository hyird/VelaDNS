#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "config.hpp"

namespace veladns {

inline constexpr std::uint16_t dns_type_a = 1;
inline constexpr std::uint16_t dns_type_cname = 5;
inline constexpr std::uint16_t dns_type_ptr = 12;
inline constexpr std::uint16_t dns_type_txt = 16;
inline constexpr std::uint16_t dns_type_aaaa = 28;
inline constexpr std::uint16_t dns_type_opt = 41;
inline constexpr std::uint16_t dns_type_rrsig = 46;
inline constexpr std::uint16_t dns_type_https = 65;
inline constexpr std::uint16_t dns_type_any = 255;

inline constexpr std::uint16_t dns_class_in = 1;

inline constexpr std::uint8_t dns_rcode_noerror = 0;
inline constexpr std::uint8_t dns_rcode_formerr = 1;
inline constexpr std::uint8_t dns_rcode_servfail = 2;
inline constexpr std::uint8_t dns_rcode_nxdomain = 3;
inline constexpr std::uint8_t dns_rcode_notimp = 4;
inline constexpr std::uint8_t dns_rcode_refused = 5;

struct parsed_query final {
    std::uint16_t id_{0};
    std::uint16_t flags_{0};
    std::string qname_{};  // normalized lowercase without trailing dot (empty for root ".")
    std::uint16_t qtype_{0};
    std::uint16_t qclass_{0};
    std::size_t question_end_{0};  // byte offset right after the first question
    bool has_edns_{false};
    std::uint16_t edns_udp_size_{512};
    bool edns_do_{false};

    [[nodiscard]] bool rd() const noexcept {
        return (flags_ & 0x0100u) != 0;
    }
};

struct response_info final {
    std::uint16_t id_{0};
    bool is_response_{false};
    bool ad_{false};
    std::uint8_t rcode_{0};
    std::uint16_t qdcount_{0};
    std::uint16_t ancount_{0};
    std::uint16_t nscount_{0};
    std::uint16_t arcount_{0};
    bool has_wanted_answer_{false};
    bool has_rrsig_{false};
    std::uint32_t min_ttl_{0};
    bool has_ttl_{false};
    std::vector<std::uint32_t> ipv4_answers_{};  // host byte order IPv4 addresses
};

[[nodiscard]] const char* rcode_name(std::uint8_t rcode) noexcept;
[[nodiscard]] bool parse_query(std::span<const std::uint8_t> packet, parsed_query& out);
[[nodiscard]] bool inspect_response(std::span<const std::uint8_t> packet, std::uint16_t expected_qtype, response_info& out);
[[nodiscard]] std::vector<std::uint8_t> build_empty_reply(const parsed_query& query, std::span<const std::uint8_t> original_request, std::uint8_t rcode);
[[nodiscard]] std::vector<std::uint8_t> build_truncated_reply(const parsed_query& query, std::span<const std::uint8_t> original_request, std::uint8_t rcode = dns_rcode_noerror);
[[nodiscard]] std::vector<std::uint8_t> build_a_reply(const parsed_query& query, std::span<const std::uint8_t> original_request, std::span<const std::array<std::uint8_t, 4>> addrs, std::uint32_t ttl, bool ad = false);
[[nodiscard]] std::vector<std::uint8_t> build_aaaa_reply(const parsed_query& query, std::span<const std::uint8_t> original_request, std::span<const std::array<std::uint8_t, 16>> addrs, std::uint32_t ttl, bool ad = false);
[[nodiscard]] std::vector<std::uint8_t> build_ptr_reply(const parsed_query& query, std::span<const std::uint8_t> original_request, std::span<const std::string> hostnames, std::uint32_t ttl);
[[nodiscard]] std::vector<std::uint8_t> build_query_packet(std::uint16_t id, std::string_view qname, std::uint16_t qtype, std::uint16_t qclass = dns_class_in, bool edns_do = false, bool cd = false, std::uint16_t udp_size = 1232);
bool rewrite_id_and_clamp_ttl(std::vector<std::uint8_t>& packet, std::uint16_t new_id, std::optional<std::uint32_t> max_ttl = std::nullopt);
bool decrement_ttl(std::vector<std::uint8_t>& packet, std::uint32_t elapsed_sec);
void normalize_reply_flags(std::vector<std::uint8_t>& packet, bool client_rd) noexcept;
void shuffle_response_answers(std::vector<std::uint8_t>& packet, const parsed_query& query, std::span<const std::uint8_t> original_request, shuffle_mode mode, std::mt19937_64& rng);

}  // namespace veladns
