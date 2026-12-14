# Third-party components

[简体中文](THIRD_PARTY.zh-CN.md)

The VelaDNS image is a pure `FROM scratch` single-layer container shipping a fully static musl binary and read-only data assets built from:

- [Standalone Asio](https://think-async.com/Asio/), Boost Software License 1.0 (header-only build dependency).
- [libunbound (Unbound)](https://github.com/NLnetLabs/unbound), BSD-3-Clause (statically linked validating & recursive DNS resolver library).
- [libevent](https://libevent.org/), BSD-3-Clause (statically linked event backend for libunbound).
- [libcurl](https://curl.se/), curl License (statically linked HTTP/2 DoH client library).
- [nghttp2](https://nghttp2.org/), MIT (statically linked HTTP/2 framing library for libcurl).
- [OpenSSL](https://www.openssl.org/), Apache-2.0 (statically linked TLS 1.3 & DNSSEC cryptography).
- [zlib](https://zlib.net/), Zlib License (statically linked compression dependency of libcurl).
- [musl libc](https://musl.libc.org/), MIT (statically linked C standard library via `cross-tools/clang-cross`).
- [Loyalsoldier v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat), GPL-3.0 (checksum-pinned `direct-list.txt` and `proxy-list.txt`).
- [Loyalsoldier clash-rules](https://github.com/Loyalsoldier/clash-rules) (commit & checksum-pinned `cncidr.txt`).
- Static runtime data files extracted from Alpine Linux 3.24 (`ca-certificates`, `dnssec-root`, `tzdata`), under their respective licenses.
