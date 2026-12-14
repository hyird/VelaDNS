#pragma once

#include <cstdio>
#include <cstdlib>
#include <exception>
#include <filesystem>
#include <functional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace veladns_test {

struct test_case final {
    std::string name_{};
    std::function<void()> fn_{};
};

inline std::vector<test_case>& registry() {
    static std::vector<test_case> cases;
    return cases;
}

struct test_registrar final {
    test_registrar(const char* name, std::function<void()> fn) {
        registry().push_back(test_case{name, std::move(fn)});
    }
};

#define VELADNS_TEST(name)                                                         \
    static void test_fn_##name();                                                  \
    static ::veladns_test::test_registrar test_reg_##name(#name, &test_fn_##name); \
    static void test_fn_##name()

#define ASSERT_TRUE(cond)                                                     \
    do {                                                                      \
        if (!(cond)) {                                                        \
            std::ostringstream oss_;                                          \
            oss_ << __FILE__ << ":" << __LINE__ << ": expected true: " #cond; \
            throw std::runtime_error(oss_.str());                             \
        }                                                                     \
    } while (false)

#define ASSERT_FALSE(cond) ASSERT_TRUE(!(cond))

#define ASSERT_EQ(a, b)                                                        \
    do {                                                                       \
        const auto lhs_ = (a);                                                 \
        const auto rhs_ = (b);                                                 \
        if (!(lhs_ == rhs_)) {                                                 \
            std::ostringstream oss_;                                           \
            oss_ << __FILE__ << ":" << __LINE__ << ": expected " #a " == " #b; \
            throw std::runtime_error(oss_.str());                              \
        }                                                                      \
    } while (false)

struct temp_directory final {
    std::filesystem::path path_;

    temp_directory() {
        auto pattern = (std::filesystem::temp_directory_path() / "veladns-test-XXXXXX").string();
        ASSERT_TRUE(::mkdtemp(pattern.data()) != nullptr);
        path_ = std::move(pattern);
    }

    temp_directory(const temp_directory&) = delete;
    temp_directory& operator=(const temp_directory&) = delete;

    ~temp_directory() {
        std::error_code ec;
        std::filesystem::remove_all(path_, ec);
    }
};

}  // namespace veladns_test
