#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace veladns {

// Immutable sorted, merged IPv4 CIDR set for lock-free O(log N) lookups across workers.
class cidr_set final {
public:
    struct range final {
        std::uint32_t start_{0};
        std::uint32_t end_{0};
    };

    [[nodiscard]] bool load_file(const std::string& path, std::string& error);
    [[nodiscard]] bool load_text(std::string_view text, std::string& error);

    [[nodiscard]] bool contains(std::uint32_t ipv4_host_order) const noexcept;
    [[nodiscard]] std::size_t size() const noexcept {
        return ranges_.size();
    }

    [[nodiscard]] static bool parse_ipv4(std::string_view text, std::uint32_t& out_host_order) noexcept;

private:
    void finalize();
    std::vector<range> ranges_;
};

}  // namespace veladns
