#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

#include "dns_wire.hpp"

namespace veladns {

// Single-threaded, lock-free TTL-aware LRU DNS cache with 10%-remaining TTL prefetch signal.
class dns_lru_cache final {
public:
    using clock_type = std::chrono::steady_clock;

    struct key final {
        std::string qname_{};
        std::uint16_t qtype_{0};
        std::uint16_t qclass_{dns_class_in};

        bool operator==(const key& other) const = default;
    };

    struct key_hash final {
        std::size_t operator()(const key& k) const noexcept {
            std::uint64_t h = std::hash<std::string>{}(k.qname_);
            h ^= (static_cast<std::uint64_t>(k.qtype_) << 16) | k.qclass_;
            h *= 0x9e3779b97f4a7c15ULL;
            h ^= (h >> 32);
            return static_cast<std::size_t>(h);
        }
    };

    explicit dns_lru_cache(std::size_t capacity = 8192) noexcept :
        capacity_(capacity) {}

    [[nodiscard]] std::optional<std::vector<std::uint8_t>> get_with_prefetch(
        const key& k,
        bool& needs_prefetch,
        clock_type::time_point now = clock_type::now()) {
        needs_prefetch = false;
        auto it = index_.find(k);
        if (it == index_.end()) {
            return std::nullopt;
        }
        auto list_it = it->second;
        if (now >= list_it->expires_at_) {
            lru_.erase(list_it);
            index_.erase(it);
            return std::nullopt;
        }
        lru_.splice(lru_.begin(), lru_, list_it);

        const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - list_it->stored_at_).count();
        const auto remaining = std::chrono::duration_cast<std::chrono::seconds>(list_it->expires_at_ - now).count();
        if (!list_it->prefetched_ && list_it->original_ttl_ >= 10 &&
            remaining <= static_cast<std::int64_t>(list_it->original_ttl_ / 10)) {
            list_it->prefetched_ = true;
            needs_prefetch = true;
        }

        std::vector<std::uint8_t> pkt = list_it->packet_;
        if (elapsed > 0) {
            decrement_ttl(pkt, static_cast<std::uint32_t>(elapsed));
        }
        return pkt;
    }

    [[nodiscard]] std::optional<std::vector<std::uint8_t>> get(const key& k, clock_type::time_point now = clock_type::now()) {
        bool ignored = false;
        return get_with_prefetch(k, ignored, now);
    }

    void put(const key& k, std::vector<std::uint8_t> packet, std::uint32_t ttl_seconds, clock_type::time_point now = clock_type::now()) {
        if (capacity_ == 0 || ttl_seconds == 0) {
            return;
        }
        const auto expires_at = now + std::chrono::seconds(ttl_seconds);
        if (auto it = index_.find(k); it != index_.end()) {
            auto list_it = it->second;
            list_it->packet_ = std::move(packet);
            list_it->stored_at_ = now;
            list_it->expires_at_ = expires_at;
            list_it->original_ttl_ = ttl_seconds;
            list_it->prefetched_ = false;
            lru_.splice(lru_.begin(), lru_, list_it);
            return;
        }
        while (lru_.size() >= capacity_) {
            const auto& back = lru_.back();
            index_.erase(back.key_);
            lru_.pop_back();
        }
        lru_.push_front(entry{k, std::move(packet), now, expires_at, ttl_seconds, false});
        index_[k] = lru_.begin();
    }

    [[nodiscard]] std::size_t size() const noexcept {
        return lru_.size();
    }

    void clear() noexcept {
        index_.clear();
        lru_.clear();
    }

private:
    struct entry final {
        key key_{};
        std::vector<std::uint8_t> packet_{};
        clock_type::time_point stored_at_{};
        clock_type::time_point expires_at_{};
        std::uint32_t original_ttl_{0};
        bool prefetched_{false};
    };

    std::size_t capacity_{0};
    std::list<entry> lru_{};
    std::unordered_map<key, std::list<entry>::iterator, key_hash> index_{};
};

}  // namespace veladns
