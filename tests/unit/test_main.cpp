#include <csignal>
#include <cstdio>
#include <exception>

#include <curl/curl.h>

#include "test_harness.hpp"

int main() {
    std::signal(SIGPIPE, SIG_IGN);
    curl_global_init(CURL_GLOBAL_ALL);

    int passed = 0;
    int failed = 0;
    for (const auto& tc : veladns_test::registry()) {
        try {
            tc.fn_();
            std::printf("[PASS] %s\n", tc.name_.c_str());
            passed++;
        } catch (const std::exception& ex) {
            std::fprintf(stderr, "[FAIL] %s: %s\n", tc.name_.c_str(), ex.what());
            failed++;
        } catch (...) {
            std::fprintf(stderr, "[FAIL] %s: unknown exception\n", tc.name_.c_str());
            failed++;
        }
    }

    curl_global_cleanup();
    std::printf("Summary: %d passed, %d failed\n", passed, failed);
    return failed == 0 ? 0 : 1;
}
