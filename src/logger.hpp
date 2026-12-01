#pragma once

#include <atomic>
#include <cstdarg>

#include "config.hpp"

namespace veladns {

class logger final {
public:
    explicit logger(log_level level = log_level::warn) noexcept :
        level_(level) {}

    void set_level(log_level level) noexcept {
        level_.store(level, std::memory_order_relaxed);
    }

    [[nodiscard]] log_level level() const noexcept {
        return level_.load(std::memory_order_relaxed);
    }

    [[nodiscard]] bool enabled(log_level l) const noexcept {
        return static_cast<int>(l) >= static_cast<int>(level_.load(std::memory_order_relaxed));
    }

    void debug(const char* fmt, ...) const __attribute__((format(printf, 2, 3)));
    void info(const char* fmt, ...) const __attribute__((format(printf, 2, 3)));
    void warn(const char* fmt, ...) const __attribute__((format(printf, 2, 3)));
    void error(const char* fmt, ...) const __attribute__((format(printf, 2, 3)));

private:
    void log_formatted(log_level l, const char* tag, const char* fmt, va_list ap) const;
    std::atomic<log_level> level_;
};

}  // namespace veladns
