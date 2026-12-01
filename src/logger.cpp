#include "logger.hpp"

#include <cstdio>
#include <ctime>
#include <mutex>

namespace veladns {

namespace {

std::mutex g_log_mutex;

}  // namespace

void logger::log_formatted(log_level l, const char* tag, const char* fmt, va_list ap) const {
    if (!enabled(l)) {
        return;
    }
    char body[2048];
    std::vsnprintf(body, sizeof(body), fmt, ap);

    const std::time_t now = std::time(nullptr);
    std::tm tm_buf{};
    localtime_r(&now, &tm_buf);
    char ts[32];
    std::strftime(ts, sizeof(ts), "%Y/%m/%d %H:%M:%S", &tm_buf);

    const std::lock_guard lock(g_log_mutex);
    std::fprintf(stderr, "%s [VelaDNS] %s %s\n", ts, tag, body);
    std::fflush(stderr);
}

void logger::debug(const char* fmt, ...) const {
    if (!enabled(log_level::debug)) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    log_formatted(log_level::debug, "DEBUG", fmt, ap);
    va_end(ap);
}

void logger::info(const char* fmt, ...) const {
    if (!enabled(log_level::info)) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    log_formatted(log_level::info, "INFO", fmt, ap);
    va_end(ap);
}

void logger::warn(const char* fmt, ...) const {
    if (!enabled(log_level::warn)) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    log_formatted(log_level::warn, "WARN", fmt, ap);
    va_end(ap);
}

void logger::error(const char* fmt, ...) const {
    if (!enabled(log_level::error)) {
        return;
    }
    va_list ap;
    va_start(ap, fmt);
    log_formatted(log_level::error, "ERROR", fmt, ap);
    va_end(ap);
}

}  // namespace veladns
