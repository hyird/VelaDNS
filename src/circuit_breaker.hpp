#pragma once

#include <chrono>
#include <cstdint>
#include <functional>
#include <string>

#include "logger.hpp"

namespace veladns {

// Worker-local, lock-free exponential backoff circuit breaker matching VelaDNS AUTO_FORWARD semantics.
class circuit_breaker final {
public:
    using clock_type = std::chrono::steady_clock;
    using duration_type = std::chrono::milliseconds;

    struct permit final {
        bool probe_{false};
    };

    struct options final {
        std::string name_{"auto_forward"};
        int failure_threshold_{5};
        duration_type initial_backoff_{1000};
        duration_type max_backoff_{30000};
    };

    struct hooks final {
        std::function<void(int state)> on_state_{};
        std::function<void(double seconds)> on_backoff_{};
        std::function<void()> on_failure_{};
        std::function<void()> on_bypass_{};
    };

    circuit_breaker(options opts, const logger& log);
    circuit_breaker(options opts, const logger& log, hooks observer);

    [[nodiscard]] bool acquire(permit& out_permit, clock_type::time_point now = clock_type::now());
    void succeed();
    void fail(permit p, const std::string& cause, clock_type::time_point now = clock_type::now());
    void release(permit p);

    [[nodiscard]] int state() const noexcept;
    [[nodiscard]] unsigned backoff_step() const noexcept {
        return backoff_step_;
    }
    [[nodiscard]] clock_type::time_point retry_at() const noexcept {
        return retry_at_;
    }
    [[nodiscard]] bool probing() const noexcept {
        return probing_;
    }

    [[nodiscard]] static duration_type exponential_delay(duration_type initial, duration_type maximum, unsigned step) noexcept;
    [[nodiscard]] static duration_type jitter_delay(duration_type nominal, duration_type maximum);

private:
    options opts_{};
    const logger& log_;
    hooks hooks_{};

    int consecutive_failures_{0};
    unsigned backoff_step_{0};
    clock_type::time_point retry_at_{};
    bool probing_{false};
};

}  // namespace veladns
