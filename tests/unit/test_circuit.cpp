#include <chrono>
#include <string>

#include "circuit_breaker.hpp"
#include "logger.hpp"
#include "test_harness.hpp"

VELADNS_TEST(circuit_breaker_lifecycle_and_backoff) {
    veladns::logger log(veladns::log_level::error);
    veladns::circuit_breaker::options opts;
    opts.failure_threshold_ = 3;
    opts.initial_backoff_ = std::chrono::milliseconds(1000);
    opts.max_backoff_ = std::chrono::milliseconds(4000);

    int last_state = -1;
    int bypass_count = 0;
    int fail_count = 0;
    veladns::circuit_breaker::hooks hooks;
    hooks.on_state_ = [&](int s) {
        last_state = s;
    };
    hooks.on_bypass_ = [&]() {
        bypass_count++;
    };
    hooks.on_failure_ = [&]() {
        fail_count++;
    };

    veladns::circuit_breaker cb(opts, log, hooks);
    auto now = veladns::circuit_breaker::clock_type::now();

    for (int i = 0; i < 2; ++i) {
        veladns::circuit_breaker::permit p;
        ASSERT_TRUE(cb.acquire(p, now));
        ASSERT_FALSE(p.probe_);
        cb.fail(p, "timeout", now);
        ASSERT_EQ(cb.state(), 0);
    }

    // 3rd failure opens circuit.
    {
        veladns::circuit_breaker::permit p;
        ASSERT_TRUE(cb.acquire(p, now));
        cb.fail(p, "timeout", now);
        ASSERT_EQ(cb.state(), 1);
        ASSERT_EQ(last_state, 1);
        ASSERT_EQ(cb.backoff_step(), 1u);
    }

    // Bypassed during backoff window.
    {
        veladns::circuit_breaker::permit p;
        ASSERT_FALSE(cb.acquire(p, now + std::chrono::milliseconds(100)));
        ASSERT_EQ(bypass_count, 1);
    }

    // Half-open single probe after retry_at_.
    const auto after_backoff = cb.retry_at() + std::chrono::milliseconds(1);
    veladns::circuit_breaker::permit probe_permit;
    ASSERT_TRUE(cb.acquire(probe_permit, after_backoff));
    ASSERT_TRUE(probe_permit.probe_);
    ASSERT_EQ(cb.state(), 2);

    // Concurrent second request while probing is bypassed.
    veladns::circuit_breaker::permit blocked;
    ASSERT_FALSE(cb.acquire(blocked, after_backoff));
    ASSERT_EQ(bypass_count, 2);

    // Canceled probe releases half-open slot without escalating backoff.
    cb.release(probe_permit);
    ASSERT_EQ(cb.state(), 1);
    ASSERT_EQ(cb.backoff_step(), 1u);

    // Re-acquire probe and fail -> backoff escalates to step 2.
    ASSERT_TRUE(cb.acquire(probe_permit, after_backoff));
    cb.fail(probe_permit, "still down", after_backoff);
    ASSERT_EQ(cb.backoff_step(), 2u);
    ASSERT_EQ(cb.state(), 1);

    // Re-acquire after step 2 backoff and succeed -> closed.
    const auto recover_time = cb.retry_at() + std::chrono::milliseconds(1);
    ASSERT_TRUE(cb.acquire(probe_permit, recover_time));
    cb.succeed();
    ASSERT_EQ(cb.state(), 0);
    ASSERT_EQ(cb.backoff_step(), 0u);
    ASSERT_FALSE(cb.is_open());
    ASSERT_EQ(cb.remaining_backoff(recover_time).count(), 0);
    ASSERT_EQ(fail_count, 4);

    // Immediate startup trip enters backoff step 1 immediately.
    cb.trip_immediately(recover_time);
    ASSERT_TRUE(cb.is_open());
    ASSERT_EQ(cb.backoff_step(), 1u);
    ASSERT_TRUE(cb.remaining_backoff(recover_time).count() > 0);
}
