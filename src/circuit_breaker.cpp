#include "circuit_breaker.hpp"

#include <algorithm>
#include <random>
#include <utility>

namespace veladns {

circuit_breaker::circuit_breaker(options opts, const logger& log) :
    circuit_breaker(std::move(opts), log, hooks{}) {}

circuit_breaker::circuit_breaker(options opts, const logger& log, hooks observer) :
    opts_(std::move(opts)),
    log_(log),
    hooks_(std::move(observer)) {}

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

circuit_breaker::duration_type circuit_breaker::jitter_delay(duration_type nominal, duration_type maximum) {
    if (nominal.count() <= 0) {
        return duration_type{0};
    }
    const auto spread = nominal.count() / 5;
    if (spread == 0) {
        return std::min(nominal, maximum);
    }
    thread_local std::mt19937_64 rng(std::random_device{}());
    std::uniform_int_distribution<std::int64_t> dist(-spread, spread);
    std::int64_t jittered = nominal.count() + dist(rng);
    if (jittered < 1) {
        jittered = 1;
    }
    if (jittered > maximum.count()) {
        jittered = maximum.count();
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
    if (backoff_step_ > 0) {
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
            log_.warn("AUTO_FORWARD failure below circuit threshold circuit=%s failures=%d threshold=%d err=%s", opts_.name_.c_str(), consecutive_failures_, opts_.failure_threshold_, cause.c_str());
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
    const duration_type delay = jitter_delay(nominal, opts_.max_backoff_);
    retry_at_ = now + delay;
    if (hooks_.on_state_) {
        hooks_.on_state_(1);
    }
    if (hooks_.on_backoff_) {
        hooks_.on_backoff_(static_cast<double>(delay.count()) / 1000.0);
    }
    log_.warn("AUTO_FORWARD circuit opened circuit=%s backoff_step=%u retry_after_ms=%lld err=%s", opts_.name_.c_str(), backoff_step_, static_cast<long long>(delay.count()), cause.c_str());
}

}  // namespace veladns
