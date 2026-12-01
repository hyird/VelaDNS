# 第三方组件

[English](THIRD_PARTY.md)

VelaDNS 镜像包含以下第三方库、工具与规则数据：

- [Standalone Asio](https://think-async.com/Asio/)，Boost Software License 1.0（仅头文件构建依赖）。
- [libunbound (Unbound)](https://github.com/NLnetLabs/unbound)，BSD-3-Clause（进程内 DNSSEC 验证与递归解析库）。
- [libcurl](https://curl.se/)，curl 许可证（HTTP/2 DoH 客户端库）。
- [OpenSSL](https://www.openssl.org/)，Apache-2.0（TLS 与加密支持）。
- [tini](https://github.com/krallin/tini)，MIT（PID 1 信号转发与孤儿进程回收）。
- [Loyalsoldier v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat)，GPL-3.0（固定校验和的 `proxy-list.txt`）。
- [Loyalsoldier clash-rules](https://github.com/Loyalsoldier/clash-rules)（固定提交与校验和的 `cncidr.txt`）。
- Alpine Linux 3.24 基础包（`ca-certificates`、`dnssec-root`、`tzdata`、`libstdc++`、`libgcc`），遵循各自许可证。
