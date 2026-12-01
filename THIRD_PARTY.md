# Third-party components

[简体中文](THIRD_PARTY.zh-CN.md)

The VelaDNS image contains third-party libraries, tools, and rule data:

- [Standalone Asio](https://think-async.com/Asio/), Boost Software License 1.0 (header-only build dependency).
- [libunbound (Unbound)](https://github.com/NLnetLabs/unbound), BSD-3-Clause (in-process validating & recursive DNS resolver library).
- [libcurl](https://curl.se/), curl License (HTTP/2 DoH client library).
- [OpenSSL](https://www.openssl.org/), Apache-2.0 (TLS & cryptography).
- [tini](https://github.com/krallin/tini), MIT (PID 1 signal forwarding & zombie reaping).
- [Loyalsoldier v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat), GPL-3.0 (checksum-pinned `proxy-list.txt`).
- [Loyalsoldier clash-rules](https://github.com/Loyalsoldier/clash-rules) (commit & checksum-pinned `cncidr.txt`).
- Alpine Linux 3.24 base packages (`ca-certificates`, `dnssec-root`, `tzdata`, `libstdc++`, `libgcc`), under their respective licenses.
