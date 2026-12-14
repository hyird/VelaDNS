cmake_minimum_required(VERSION 3.24)

option(VELADNS_ENABLE_TESTS "Build VelaDNS C++ unit tests" ON)
option(VELADNS_ENABLE_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(VELADNS_WARNINGS_AS_ERROR "Treat compiler warnings as errors" ON)
option(VELADNS_USE_VCPKG "Auto-configure vcpkg manifest mode when VCPKG_ROOT is set" ON)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR AND VELADNS_USE_VCPKG)
    list(APPEND VCPKG_OVERLAY_TRIPLETS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/triplets")
    list(REMOVE_DUPLICATES VCPKG_OVERLAY_TRIPLETS)
    list(APPEND VCPKG_OVERLAY_PORTS "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ports")
    list(REMOVE_DUPLICATES VCPKG_OVERLAY_PORTS)

    if(NOT DEFINED CMAKE_TOOLCHAIN_FILE AND NOT "$ENV{VCPKG_ROOT}" STREQUAL "")
        file(TO_CMAKE_PATH "$ENV{VCPKG_ROOT}" _veladns_vcpkg_root)
        set(CMAKE_TOOLCHAIN_FILE "${_veladns_vcpkg_root}/scripts/buildsystems/vcpkg.cmake"
            CACHE FILEPATH "Toolchain file selected from VCPKG_ROOT")
        if(NOT EXISTS "${CMAKE_TOOLCHAIN_FILE}")
            message(FATAL_ERROR "VCPKG_ROOT does not contain scripts/buildsystems/vcpkg.cmake: $ENV{VCPKG_ROOT}")
        endif()
    endif()
endif()

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/vcpkg.json")
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/vcpkg.json" _veladns_manifest)
string(JSON _veladns_project_version GET "${_veladns_manifest}" version-string)

project(veladns VERSION ${_veladns_project_version} LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)

include(cmake/release.cmake)

find_package(Threads REQUIRED)

find_package(asio CONFIG QUIET)
if(TARGET asio::asio)
    set(VELADNS_ASIO_TARGET asio::asio)
else()
    find_path(ASIO_INCLUDE_DIR NAMES asio.hpp REQUIRED)
endif()

find_package(CURL CONFIG QUIET)
if(TARGET CURL::libcurl)
    set(VELADNS_CURL_TARGET CURL::libcurl)
else()
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBCURL REQUIRED IMPORTED_TARGET libcurl)
    set(VELADNS_CURL_TARGET PkgConfig::LIBCURL)
endif()

find_path(UNBOUND_INCLUDE_DIR NAMES unbound.h REQUIRED)
find_library(UNBOUND_LIBRARY NAMES unbound REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS SSL Crypto)

add_library(veladns_unbound INTERFACE)
add_library(veladns::unbound ALIAS veladns_unbound)
target_include_directories(veladns_unbound INTERFACE ${UNBOUND_INCLUDE_DIR})
target_link_libraries(veladns_unbound INTERFACE ${UNBOUND_LIBRARY} OpenSSL::SSL OpenSSL::Crypto)
if(VELADNS_USE_VCPKG AND VCPKG_TARGET_TRIPLET)
    # Our static libunbound port uses libevent instead of its select-only backend.
    find_library(LIBEVENT_LIBRARY NAMES event REQUIRED)
    target_link_libraries(veladns_unbound INTERFACE ${LIBEVENT_LIBRARY})
endif()

add_library(veladns_core STATIC
    src/config.cpp
    src/logger.cpp
    src/dns_wire.cpp
    src/cidr_set.cpp
    src/hosts_matcher.cpp
    src/domain_rules.cpp
    src/circuit_breaker.cpp
    src/metrics.cpp
    src/http_admin.cpp
    src/rule_publisher.cpp
    src/unbound_client.cpp
    src/curl_multi_asio.cpp
    src/tcp_dns_client.cpp
    src/doh_bridge.cpp
    src/dns_router.cpp
    src/dns_server.cpp
    src/healthcheck.cpp
)

target_include_directories(veladns_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)
if(NOT VELADNS_ASIO_TARGET)
    target_include_directories(veladns_core PUBLIC ${ASIO_INCLUDE_DIR})
endif()

target_compile_definitions(veladns_core PUBLIC
    ASIO_STANDALONE
    ASIO_NO_DEPRECATED
    ASIO_DISABLE_SMALL_BLOCK_RECYCLING
    ASIO_DISABLE_AWAITABLE_FRAME_RECYCLING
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
    veladns::unbound
    ${VELADNS_CURL_TARGET}
    Threads::Threads
)
if(VELADNS_ASIO_TARGET)
    target_link_libraries(veladns_core PUBLIC ${VELADNS_ASIO_TARGET})
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # Static C/C++ runtime + 2 MiB default pthread stack on musl (covers libunbound/libcurl threads).
    target_compile_options(veladns_core PUBLIC
        "$<$<CONFIG:Release>:-ffunction-sections;-fdata-sections>"
    )
    target_link_options(veladns_core PUBLIC
        -static-libgcc
        -static-libstdc++
        -Wl,-z,stack-size=2097152
        "$<$<CONFIG:Release>:-Wl,--gc-sections>"
    )
endif()

if(VELADNS_ENABLE_SANITIZERS)
    target_compile_options(veladns_core PUBLIC -fsanitize=address,undefined -fno-omit-frame-pointer -g)
    target_link_options(veladns_core PUBLIC -fsanitize=address,undefined)
endif()

add_executable(veladns src/main.cpp)
target_compile_definitions(veladns PRIVATE VELADNS_VERSION_STR="${PROJECT_VERSION}")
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
        tests/unit/test_server.cpp
    )
    target_link_libraries(veladns_unit_tests PRIVATE veladns_core)
    add_test(NAME veladns_unit_tests COMMAND veladns_unit_tests)
endif()
