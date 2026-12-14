vcpkg_download_distfile(ARCHIVE
    URLS
        "https://nlnetlabs.nl/downloads/unbound/unbound-${VERSION}.tar.gz"
    FILENAME "unbound-${VERSION}.tar.gz"
    SHA512 a4e9e88feda033d4311f573fda624bcb5f964a7bf21639d3a0719a384aef72b594f56f58b42cdca897f0c07d2f343179e56c330c153052040902aed66522c9fc
)

vcpkg_extract_source_archive(
    SOURCE_PATH
    ARCHIVE "${ARCHIVE}"
    SOURCE_BASE "unbound-${VERSION}"
)

if(VCPKG_TARGET_ARCHITECTURE STREQUAL "arm64")
    set(VCPKG_MAKE_BUILD_TRIPLET "--host=aarch64-unknown-linux-musl")
elseif(VCPKG_TARGET_ARCHITECTURE STREQUAL "arm")
    set(VCPKG_MAKE_BUILD_TRIPLET "--host=armv7-unknown-linux-musleabihf")
endif()

vcpkg_make_configure(
    SOURCE_PATH "${SOURCE_PATH}"
    COPY_SOURCE
    OPTIONS
        --with-libunbound-only
        # configure checks for expat.h even when unbound-anchor is not built.
        "--with-libexpat=${CURRENT_INSTALLED_DIR}"
        # The built-in select backend cannot monitor descriptors >= FD_SETSIZE.
        "--with-libevent=${CURRENT_INSTALLED_DIR}"
        --with-pthreads
        --disable-flto
        --disable-gost
        --disable-dsa
        --disable-rpath
        --disable-tfo-client
        --disable-tfo-server
        "LDFLAGS=\$LDFLAGS -static"
    OPTIONS_RELEASE
        "--with-ssl=${CURRENT_INSTALLED_DIR}"
    OPTIONS_DEBUG
        "--with-ssl=${CURRENT_INSTALLED_DIR}/debug"
        "CPPFLAGS=\$CPPFLAGS -I${CURRENT_INSTALLED_DIR}/include"
)

vcpkg_make_install(TARGETS lib install-lib)
vcpkg_fixup_pkgconfig()

file(REMOVE_RECURSE
    "${CURRENT_PACKAGES_DIR}/debug/include"
    "${CURRENT_PACKAGES_DIR}/debug/share"
    "${CURRENT_PACKAGES_DIR}/share/man"
)

vcpkg_install_copyright(FILE_LIST "${SOURCE_PATH}/LICENSE")
