#include "circuit_breaker.hpp"

#include <algorithm>
#include <utility>

namespace veladns {

circuit_breaker::circuit_breaker(options opts, const logger& log) :
    circuit_breaker(std::move(opts), log, hooks{}) {}

circuit_breaker::circuit_breaker(options opts, const logger& log, hooks observer) :
    opts_(std::move(opts)),
    log_(log),
    hooks_(std::move(observer)),
    rng_(std::random_device{}()) {}

circuit_breaker::duration_type circuit_breaker::exponential_delay(duration_type initial, duration_type maximum, unsigned step) noexcept {
    duration_type delay = initial;
    for (unsigned i = 1; i < step && delay < maximum; ++i) {
        if (delay.count() > maximum.count() / 2) {
            return maximum;
        }
        delay *= 2;
    }
    return std::min(delay, maximum);
}

circuit_breaker::duration_type circuit_breaker::jitter_delay_for(duration_type nominal) noexcept {
    if (nominal.count() <= 0) {
        return duration_type{0};
    }
    const auto spread = nominal.count() / 5;
    std::int64_t jittered = nominal.count();
    if (spread > 0) {
        std::uniform_int_distribution<std::int64_t> dist(-spread, spread);
        jittered += dist(rng_);
    }
    const std::int64_t floor_ms = std::max<std::int64_t>(1, opts_.min_jittered_backoff_.count());
    if (jittered < floor_ms) {
        jittered = floor_ms;
    }
    if (jittered > opts_.max_backoff_.count()) {
        jittered = opts_.max_backoff_.count();
    }
    return duration_type{jittered};
}

int circuit_breaker::state() const noexcept {
    if (backoff_step_ == 0) {
        return 0;
    }
    if (probing_) {
        return 2;
    }
    return 1;
}

circuit_breaker::duration_type circuit_breaker::remaining_backoff(clock_type::time_point now) const noexcept {
    if (backoff_step_ == 0 || retry_at_ <= now) {
        return duration_type{0};
    }
    return std::chrono::duration_cast<duration_type>(retry_at_ - now);
}

bool circuit_breaker::acquire(permit& out_permit, clock_type::time_point now) {
    out_permit = permit{};
    if (backoff_step_ == 0) {
        return true;
    }
    if (now < retry_at_ || probing_) {
        if (hooks_.on_bypass_) {
            hooks_.on_bypass_();
        }
        return false;
    }
    probing_ = true;
    out_permit.probe_ = true;
    if (hooks_.on_state_) {
        hooks_.on_state_(2);
    }
    if (hooks_.on_backoff_) {
        hooks_.on_backoff_(0.0);
    }
    return true;
}

void circuit_breaker::succeed() {
    if (opts_.log_events_ && backoff_step_ > 0) {
        log_.info("AUTO_FORWARD circuit recovered circuit=%s", opts_.name_.c_str());
    }
    consecutive_failures_ = 0;
    backoff_step_ = 0;
    retry_at_ = clock_type::time_point{};
    probing_ = false;
    if (hooks_.on_state_) {
        hooks_.on_state_(0);
    }
    if (hooks_.on_backoff_) {
        hooks_.on_backoff_(0.0);
    }
}

void circuit_breaker::release(permit p) {
    if (p.probe_ && probing_) {
        probing_ = false;
        if (hooks_.on_state_) {
            hooks_.on_state_(backoff_step_ > 0 ? 1 : 0);
        }
    }
}

void circuit_breaker::trip_immediately(clock_type::time_point now) {
    if (backoff_step_ == 0) {
        backoff_step_ = 1;
        consecutive_failures_ = opts_.failure_threshold_;
    }
    probing_ = false;
    const duration_type nominal = exponential_delay(opts_.initial_backoff_, opts_.max_backoff_, backoff_step_);
    const duration_type delay = jitter_delay_for(nominal);
    retry_at_ = now + delay;
    if (hooks_.on_state_) {
        hooks_.on_state_(1);
    }
    if (hooks_.on_backoff_) {
        hooks_.on_backoff_(static_cast<double>(delay.count()) / 1000.0);
    }
}

void circuit_breaker::fail(permit p, const std::string& cause, clock_type::time_point now) {
    if (hooks_.on_failure_) {
        hooks_.on_failure_();
    }

    if (backoff_step_ == 0) {
        if (p.probe_) {
            return;
        }
        consecutive_failures_++;
        if (consecutive_failures_ < opts_.failure_threshold_) {
            if (opts_.log_events_) {
                log_.warn("AUTO_FORWARD failure below circuit threshold circuit=%s failures=%d threshold=%d err=%s", opts_.name_.c_str(), consecutive_failures_, opts_.failure_threshold_, cause.c_str());
            }
            return;
        }
        backoff_step_ = 1;
    } else {
        if (!p.probe_ || !probing_) {
            return;
        }
        backoff_step_++;
    }

    probing_ = false;
    const duration_type nominal = exponential_delay(opts_.initial_backoff_, opts_.max_backoff_, backoff_step_);
    const duration_type delay = jitter_delay_for(nominal);
    retry_at_ = now + delay;
    if (hooks_.on_state_) {
        hooks_.on_state_(1);
    }
    if (hooks_.on_backoff_) {
        hooks_.on_backoff_(static_cast<double>(delay.count()) / 1000.0);
    }
    if (opts_.log_events_) {
        log_.warn("AUTO_FORWARD circuit opened circuit=%s backoff_step=%u retry_after_ms=%lld err=%s", opts_.name_.c_str(), backoff_step_, static_cast<long long>(delay.count()), cause.c_str());
    }
}

}  // namespace veladns
