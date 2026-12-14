#pragma once

#include <cstdarg>

#include "config.hpp"

namespace veladns {

class logger final {
public:
    explicit logger(log_level level = log_level::warn) noexcept :
        level_(level) {}

    [[nodiscard]] bool enabled(log_level l) const noexcept {
        return static_cast<int>(l) >= static_cast<int>(level_);
    }

    void debug(const char* fmt, ...) const __attribute__((format(printf, 2, 3)));
    void info(const char* fmt, ...) const __attribute__((format(printf, 2, 3)));
    void warn(const char* fmt, ...) const __attribute__((format(printf, 2, 3)));
    void error(const char* fmt, ...) const __attribute__((format(printf, 2, 3)));

private:
    void log_formatted(log_level l, const char* tag, const char* fmt, va_list ap) const;
    log_level level_;
};

}  // namespace veladns
