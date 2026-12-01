# Prebuilt LLVM/Clang musl cross-compilation toolchain managed via mise
# (github:cross-tools/clang-cross), modeled after Ruvia's cmake/llvm.cmake.

set(CMAKE_SYSTEM_NAME Linux)

if(DEFINED VELADNS_MUSL_TARGET AND NOT "${VELADNS_MUSL_TARGET}" STREQUAL "")
    set(_veladns_target "${VELADNS_MUSL_TARGET}")
elseif(NOT "$ENV{VELADNS_MUSL_TARGET}" STREQUAL "")
    set(_veladns_target "$ENV{VELADNS_MUSL_TARGET}")
elseif(DEFINED VCPKG_TARGET_ARCHITECTURE)
    if(VCPKG_TARGET_ARCHITECTURE STREQUAL "arm64")
        set(_veladns_target "aarch64-unknown-linux-musl")
    elseif(VCPKG_TARGET_ARCHITECTURE STREQUAL "arm")
        set(_veladns_target "armv7-unknown-linux-musleabihf")
    else()
        set(_veladns_target "x86_64-unknown-linux-musl")
    endif()
else()
    set(_veladns_target "x86_64-unknown-linux-musl")
endif()

if(_veladns_target STREQUAL "aarch64-unknown-linux-musl")
    set(CMAKE_SYSTEM_PROCESSOR aarch64)
    set(_veladns_root_env "$ENV{VELADNS_MUSL_ROOT_ARM64}")
elseif(_veladns_target STREQUAL "armv7-unknown-linux-musleabihf")
    set(CMAKE_SYSTEM_PROCESSOR armv7l)
    set(_veladns_root_env "$ENV{VELADNS_MUSL_ROOT_ARM}")
else()
    set(CMAKE_SYSTEM_PROCESSOR x86_64)
    set(_veladns_root_env "$ENV{VELADNS_MUSL_ROOT_X64}")
    if(NOT _veladns_root_env)
        set(_veladns_root_env "$ENV{RUVIA_MUSL_ROOT}")
    endif()
endif()

if(NOT _veladns_root_env)
    set(_veladns_root_env "$ENV{VELADNS_MUSL_ROOT}")
endif()

set(VELADNS_MUSL_ROOT "${_veladns_root_env}" CACHE PATH "Prebuilt LLVM musl toolchain root")
if(NOT VELADNS_MUSL_ROOT OR NOT EXISTS "${VELADNS_MUSL_ROOT}/${_veladns_target}/sysroot")
    find_program(VELADNS_MISE_EXECUTABLE mise)
    if(VELADNS_MISE_EXECUTABLE)
        execute_process(
            COMMAND "${VELADNS_MISE_EXECUTABLE}" where github:cross-tools/clang-cross
            OUTPUT_VARIABLE _veladns_mise_dir
            OUTPUT_STRIP_TRAILING_WHITESPACE
            RESULT_VARIABLE _veladns_mise_rc
        )
        if(_veladns_mise_rc EQUAL 0 AND EXISTS "${_veladns_mise_dir}/${_veladns_target}/bin/clang++")
            set(VELADNS_MUSL_ROOT "${_veladns_mise_dir}/${_veladns_target}")
        endif()
    endif()
endif()

if(NOT EXISTS "${VELADNS_MUSL_ROOT}/bin/clang++")
    message(FATAL_ERROR
        "LLVM musl toolchain for ${_veladns_target} not found. "
        "Install github:cross-tools/clang-cross with mise, or set VELADNS_MUSL_ROOT.")
endif()

set(CMAKE_C_COMPILER "${VELADNS_MUSL_ROOT}/bin/clang")
set(CMAKE_CXX_COMPILER "${VELADNS_MUSL_ROOT}/bin/clang++")
set(CMAKE_C_COMPILER_TARGET "${_veladns_target}")
set(CMAKE_CXX_COMPILER_TARGET "${_veladns_target}")
set(CMAKE_SYSROOT "${VELADNS_MUSL_ROOT}/${_veladns_target}/sysroot")
set(CMAKE_AR "${VELADNS_MUSL_ROOT}/bin/llvm-ar")
set(CMAKE_RANLIB "${VELADNS_MUSL_ROOT}/bin/llvm-ranlib")
set(CMAKE_STRIP "${VELADNS_MUSL_ROOT}/bin/llvm-strip")
set(CMAKE_EXE_LINKER_FLAGS_INIT "-fuse-ld=lld -static")
set(CMAKE_SHARED_LINKER_FLAGS_INIT "-fuse-ld=lld")
set(CMAKE_MODULE_LINKER_FLAGS_INIT "-fuse-ld=lld")
