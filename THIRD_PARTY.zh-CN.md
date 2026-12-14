# 第三方组件

[English](THIRD_PARTY.md)

VelaDNS 镜像为纯 `FROM scratch` 单层容器，仅包含全静态 musl 可执行文件与只读数据资产，构建自以下组件：

- [Standalone Asio](https://think-async.com/Asio/)，Boost Software License 1.0（仅头文件构建依赖）。
- [libunbound (Unbound)](https://github.com/NLnetLabs/unbound)，BSD-3-Clause（静态链接的进程内 DNSSEC 验证与递归解析库）。
- [libevent](https://libevent.org/)，BSD-3-Clause（静态链接的 libunbound 事件后端）。
- [libcurl](https://curl.se/)，curl 许可证（静态链接的 HTTP/2 DoH 客户端库）。
- [nghttp2](https://nghttp2.org/)，MIT（静态链接的 HTTP/2 协议库）。
- [OpenSSL](https://www.openssl.org/)，Apache-2.0（静态链接的 TLS 1.3 与 DNSSEC 加密库）。
- [zlib](https://zlib.net/)，Zlib 许可证（静态链接的 libcurl 压缩依赖）。
- [musl libc](https://musl.libc.org/)，MIT（经 `cross-tools/clang-cross` 静态链接的 C 标准库）。
- [Loyalsoldier v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)，GPL-3.0（固定校验和的 `direct-list.txt` 与 `proxy-list.txt`）。
- [Loyalsoldier clash-rules](https://github.com/Loyalsoldier/clash-rules)（固定提交与校验和的 `cncidr.txt`）。
- 从 Alpine Linux 3.24 提取的静态只读数据文件（`ca-certificates`、`dnssec-root`、`tzdata`），遵循各自许可证。
