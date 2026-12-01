# VelaDNS

[English](README.md) | 简体中文

VelaDNS 是一个纯 C++20 单进程、同构 Share-Nothing 架构的故障关闭型分流 DNS 容器，面向 RouterOS、Mihomo 与 Linux 容器宿主机设计。

## 架构特点

- **100% 同构 Share-Nothing Worker**：每个 Worker 线程独占一个单所有者 standalone Asio `io_context`（`ASIO_CONCURRENCY_HINT_UNSAFE_IO`），全部 Worker 通过 `SO_REUSEPORT` 同构监听 `:53`（UDP/TCP）、`:5304`（UDP/TCP）与 `:5308`（HTTP），不存在特殊 Worker。
- **进程内 `libunbound` + C++20 协程**：每个 Worker 内置独立的 DNSSEC 验证型（`validator iterator`）与明文递归分类（`iterator`）`libunbound` 上下文，经 `ub_fd()` 与 `ub_resolve_async()` 直接接入 Asio 事件循环。
- **分层交错对冲 HTTP/2 DoH 网桥**：每个 Worker 拥有独立回环 DoH 网桥与 `libcurl` `curl_multi`（HTTP/2 多路复用），支持严格信任层级、层内交错对冲、指数退避以及不阻塞正常查询的后台异步半开探测。
- **无锁规则热更新**：协调线程通过 Linux `inotify`（200 ms 防抖）监控 `/data/direct.txt` 与 `/data/proxy.txt`，在 Worker 线程外完成净化与不可变匹配器编译，并以 Prepare-Commit 方式原子投递到各 Worker 缓存行对齐的无锁邮箱。
- **零运行期写盘**：DNSSEC 信任锚直接从 `/usr/share/dnssec-root/trusted-key.key` 只读加载进内存，无需任何子进程配置文件或可写运行时目录。

```mermaid
flowchart LR
    client["客户端 (:53 UDP/TCP)"] --> worker["同构 Share-Nothing Worker (SO_REUSEPORT)"]
    mihomo_real["Mihomo 真实 DNS (:5304 UDP/TCP)"] --> worker
    prom["指标 / 健康检查 (:5308 HTTP)"] --> worker
    worker --> rules["零分配规则快照 (direct / proxy)"]
    worker --> rec["私有 libunbound (递归 CN 分类)"]
    worker --> sec["私有 libunbound (DNSSEC 验证) + LRU 缓存"]
    sec --> doh["私有回环 DoH 网桥 (libcurl HTTP/2)"]
    worker --> af["可选 Mihomo TCP 转发 + 熔断器"]
```

## 请求流程

`:53` 端口严格按以下顺序处理请求：

1. 拒绝 `AAAA` 与 `HTTPS`（空 `NOERROR`）、`ANY`（`REFUSED`）以及私有域名（`NXDOMAIN`）。
2. 命中 `direct.txt` -> 走加密并经 DNSSEC 验证的真实解析。
3. 命中 `proxy.txt`（用户 + 内置）-> 仅转发给 Mihomo（不可用或未启用时严格返回 `SERVFAIL`，绝不回退真实 IP）。
4. 未知域名 -> 非 `A` 查询直接走加密 DNSSEC 解析；`A` 查询先经本地递归 `libunbound` 并用 `cncidr.txt` 分类：
   - 命中大陆 IP -> 直接返回；
   - 非大陆 IP -> 丢弃明文结果，改走加密 DNSSEC 验证解析；若为有效 `A` 且启用了 `AUTO_FORWARD`，转发 Mihomo 获取 fake-IP（失败时复用已验证真实应答并将 TTL 钳制为 5 秒）。

VelaDNS 从不缓存 fake-IP；DNSSEC 校验失败严格返回 `SERVFAIL`（`ANCOUNT=0`）；`NXDOMAIN` 与 NODATA 不会被转成 fake-IP。

## 快速开始

纯加密真实 IP 模式：

```sh
docker run -d \
  --name veladns \
  --restart unless-stopped \
  -v ./data:/data \
  -p 53:53/udp -p 53:53/tcp \
  -p 5304:5304/udp -p 5304:5304/tcp \
  -p 127.0.0.1:5308:5308/tcp \
  ghcr.io/hyird/veladns:latest
```

Mihomo fake-IP 模式：

```sh
docker run -d \
  --name veladns \
  --restart unless-stopped \
  -v ./data:/data \
  -e AUTO_FORWARD=172.16.0.101 \
  -p 53:53/udp -p 53:53/tcp \
  -p 5304:5304/udp -p 5304:5304/tcp \
  -p 127.0.0.1:5308:5308/tcp \
  ghcr.io/hyird/veladns:latest
```

同时提供 [docker-compose.yml](docker-compose.yml) 与 [routeros/install.rsc](routeros/install.rsc)。

## 配置

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `AUTO_FORWARD` | `no` | `no` 或 Mihomo TCP DNS `host[:port]`（默认端口 `53`） |
| `LOG_LEVEL` | `warn` | `debug`、`info`、`warn` 或 `error` |
| `VELADNS_WORKERS` | `clamp(cpus, 1, 4)` | 同构 Share-Nothing Worker 数量（`1`–`32`） |

### DoH 信任层级与交错对冲

| 层级 | 上游 | 预算 | 层内交错延迟 |
| --- | --- | --- | --- |
| Tier 1（启用 `AUTO_FORWARD` 时） | `nextdns-via-auto-forward`、`quad9-via-auto-forward`、`cloudflare-via-auto-forward` | 2.5 s | 500 ms |
| Tier 2（直连回退） | `cloudflare`、`360` | 5 s 剩余预算 | 150 ms |

## 端口与可观测性

| 端口 | 协议 | 用途 |
| --- | --- | --- |
| `53` | UDP/TCP | 客户端分流 DNS |
| `5304` | UDP/TCP | 面向 Mihomo 的加密 DNSSEC 真实 IP 监听 |
| `5308` | HTTP | `/metrics`、`/livez`、`/readyz`、`/dependencies`（仅向可信监控网段开放） |

手动功能型健康检查：

```sh
docker exec veladns /usr/local/bin/veladns healthcheck
```

`http://127.0.0.1:5308/metrics` 导出的主要指标族：

- `veladns_queries_total`、`veladns_query_errors_total`、`veladns_query_canceled_total`、`veladns_queries_in_flight`、`veladns_query_duration_milliseconds_*`
- `veladns_decisions_total`
- `veladns_circuit_*`
- `veladns_component_up`、`veladns_workers_total`
- `veladns_doh_upstream_*`

## 自定义规则

`/data/direct.txt` 与 `/data/proxy.txt` 支持以下域名规则语法：

```text
domain:example.com
full:www.example.com
keyword:example
regexp:^api[0-9]+\.example\.com$
```

保存后经约 200 ms 防抖原地热加载，不重启进程。注释与非法行会被自动净化；若一次修改全部为非法规则，自动恢复上一次有效内容。

## 本地构建与测试

参考 Ruvia 的 `mise`（`github:cross-tools/clang-cross`）+ `vcpkg` 全静态 musl 构建：

```sh
cmake -S . -B build -G Ninja \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_COMPILE_WARNING_AS_ERROR=ON \
  -DVELADNS_ENABLE_TESTS=ON \
  -DVCPKG_TARGET_TRIPLET=x64-linux-musl \
  -DVCPKG_HOST_TRIPLET=x64-linux-musl \
  -DVCPKG_CHAINLOAD_TOOLCHAIN_FILE="$PWD/cmake/llvm.cmake"
cmake --build build -j"$(nproc)"
ctest --test-dir build --output-on-failure
```

系统库 ASan/UBSan 调试构建：

```sh
cmake -S . -B build-asan -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DVELADNS_USE_VCPKG=OFF \
  -DVELADNS_ENABLE_TESTS=ON \
  -DVELADNS_ENABLE_SANITIZERS=ON
cmake --build build-asan -j"$(nproc)"
ctest --test-dir build-asan --output-on-failure
```

纯 `FROM scratch` 镜像与集成测试：

```sh
docker build -t veladns:test .
sh tests/integration.sh veladns:test
```

第三方库与规则数据许可证见 [THIRD_PARTY.zh-CN.md](THIRD_PARTY.zh-CN.md)。
