cmake_minimum_required(VERSION 3.20)
project(veladns VERSION 6.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(VELADNS_ENABLE_TESTS "Build VelaDNS C++ unit tests" ON)
option(VELADNS_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(VELADNS_WARNINGS_AS_ERROR "Treat compiler warnings as errors" ON)
set(VELADNS_VERSION "dev" CACHE STRING "Version string printed by veladns version")

find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)

pkg_check_modules(LIBUNBOUND REQUIRED IMPORTED_TARGET libunbound)
pkg_check_modules(LIBCURL REQUIRED IMPORTED_TARGET libcurl)

find_path(ASIO_INCLUDE_DIR NAMES asio.hpp REQUIRED)

add_library(veladns_core STATIC
    src/config.cpp
    src/logger.cpp
    src/dns_wire.cpp
    src/cidr_set.cpp
    src/domain_rules.cpp
    src/circuit_breaker.cpp
    src/metrics.cpp
    src/http_admin.cpp
    src/rule_publisher.cpp
    src/unbound_client.cpp
    src/curl_multi_asio.cpp
    src/tcp_dns_client.cpp
    src/doh_bridge.cpp
    src/worker.cpp
    src/healthcheck.cpp
)

target_include_directories(veladns_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${ASIO_INCLUDE_DIR}
)

target_compile_definitions(veladns_core PUBLIC
    ASIO_STANDALONE
    ASIO_NO_DEPRECATED
    ASIO_DISABLE_SMALL_BLOCK_RECYCLING
    ASIO_DISABLE_AWAITABLE_FRAME_RECYCLING
    VELADNS_VERSION_STR="${VELADNS_VERSION}"
)

target_compile_options(veladns_core PUBLIC
    -Wall
    -Wextra
    -Wpedantic
    -Wno-unused-parameter
)

if(VELADNS_WARNINGS_AS_ERROR)
    target_compile_options(veladns_core PUBLIC -Werror)
endif()

target_link_libraries(veladns_core PUBLIC
    Threads::Threads
    PkgConfig::LIBUNBOUND
    PkgConfig::LIBCURL
)

# Ensure default pthread stack size is 2 MiB on musl libc (covers libunbound/libcurl internal threads).
target_link_options(veladns_core PUBLIC -Wl,-z,stack-size=2097152)

if(VELADNS_ENABLE_SANITIZERS)
    target_compile_options(veladns_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer -g)
    target_link_options(veladns_core PUBLIC -fsanitize=address,undefined)
endif()

add_executable(veladns src/main.cpp)
target_link_libraries(veladns PRIVATE veladns_core)

if(VELADNS_ENABLE_TESTS)
    enable_testing()
    add_executable(veladns_unit_tests
        tests/unit/test_main.cpp
        tests/unit/test_config.cpp
        tests/unit/test_dns_wire.cpp
        tests/unit/test_cidr.cpp
        tests/unit/test_rules.cpp
        tests/unit/test_cache.cpp
        tests/unit/test_circuit.cpp
        tests/unit/test_http_admin.cpp
        tests/unit/test_doh_bridge.cpp
        tests/unit/test_worker.cpp
    )
    target_link_libraries(veladns_unit_tests PRIVATE veladns_core)
    add_test(NAME veladns_unit_tests COMMAND veladns_unit_tests)
endif()
