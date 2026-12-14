# VelaDNS

[English](README.md) | 简体中文

VelaDNS 是一个纯 C++20 单进程、单事件循环（Single-Reactor）架构的抗污染智能分流 DNS 容器，面向 RouterOS、Mihomo 与 Linux 容器宿主机设计。

## 架构特点

- **单事件循环（Single-Reactor）零锁架构**：主线程运行单一 standalone Asio `io_context`（`ASIO_CONCURRENCY_HINT_UNSAFE_IO`），统一驱动 `:53`（UDP/TCP）、`:5304`（UDP/TCP）、`:5308`（HTTP）、DoH 网桥、`inotify` 规则热更新与信号处理。VelaDNS 不对 UDP 在途查询和 TCP 客户端数设固定上限，实际容量取决于可用内存、文件描述符、内核套接字队列和上游吞吐。
- **独立的双通道缓存**：加密 DoH 验证通道与明文递归通道各自维护 LRU 缓存，合并同一记录的并发查询，并在 TTL 剩余 10% 时后台预取。两个通道的 `libunbound` 使用相同上限：正缓存 600 秒，负缓存 60 秒；过期记录最多可用于兜底 1 小时，兜底应答 TTL 为 30 秒。
- **分层交错对冲 HTTP/2 DoH 网桥**：回环 DoH 网桥基于 `libcurl` `curl_multi` 复用 HTTP/2 连接，支持严格信任层级、层内交错对冲、统一熔断器指数退避与后台异步半开探测。
- **持久化 TCP 复用转发**：Mihomo `AUTO_FORWARD` 与 DoH Bootstrap 共用 RFC 7766 TCP Pipelining 长连接（按 DNS Transaction ID 多路复用、断线自动重连及熔断保护）。
- **域名规则与静态 Hosts**：内置 `direct.txt` 与 `proxy.txt` 仅在启动时加载。反向 Trie 按完整域名标签匹配。`:53` 复用域名规则判定，不缓存 Fake-IP 应答或 IP 归属判定。`/data/{hosts,direct,realip,proxy}.txt` 经 `inotify`（200 ms 防抖）热加载，生效时清除旧判定，不改写文件。
- **支持只读运行**：从 `/usr/share/dnssec-root/trusted-key.key` 加载 DNSSEC 信任锚，`/data` 可挂载为只读卷。

```mermaid
flowchart LR
    client["客户端 (:53 UDP/TCP)"] --> server["单线程 Asio 服务器"]
    mihomo_real["Mihomo 真实 DNS (:5304 UDP/TCP)"] --> server
    prom["指标 / 健康检查 (:5308 HTTP)"] --> server
    server --> router["DNS 路由引擎 (dns_router)"]
    router --> hosts["静态 Hosts + PTR (/data/hosts.txt)"]
    router --> rules["三层规则 (realip / direct / proxy) + 内置 CN/Proxy 库"]
    router --> rec["国内通道 (libunbound 递归 + LRU + Singleflight)"]
    router --> sec["加密通道 (libunbound DNSSEC + LRU + Singleflight)"]
    sec --> doh["回环 DoH 网桥 (libcurl HTTP/2)"]
    router --> af["可选 Mihomo 持久 TCP Pipelining 转发 + 熔断器"]
```

## 请求流程

`:53` 端口严格按以下顺序处理请求：

1. **协议与 `IPV6=no` 前置过滤**：拒绝 `ANY`（`REFUSED`）、`HTTPS`（空 `NOERROR`）及 `IPV6=no` 下的 `AAAA`（空 `NOERROR`）。
2. **`/data/hosts.txt`**：匹配本地静态 `A`/`AAAA` 映射与自动生成的 IPv4/IPv6 反向 `PTR` 记录（域名存在但无目标地址族时返回空 `NOERROR`）。
3. **内网与 RFC 6761 防泄漏拦截**：本地拦截私有域名（`localhost`、`local`、`localdomain`、`lan`、`home.arpa`、`internal`、`corp`、`home`、`onion`、`invalid`）、RFC 1918/6303/CGNAT/ULA/Link-Local/文档网段反向 PTR，以及 Mihomo Fake-IP 反向 PTR（`198.18.0.0/15`、`fc00::/7`），直接返回 `NXDOMAIN`。
4. **`/data/realip.txt`**：强制走加密并经 DNSSEC 验证的真实 IP 解析（同时绕过明文递归与 Mihomo Fake-IP）。
5. **`/data/direct.txt`**：强制走本地国内递归 `libunbound` 解析以保证国内 CDN 就近调度（支持 `CN_FALLBACK` 回退加密 DoH）；优先级高于内置 `proxy.txt`。
6. **`proxy.txt`（用户 `/data/proxy.txt` + 内置 `proxy.txt`）**：
   - 启用 `AUTO_FORWARD` 时：仅转发 Mihomo Fake-IP（`yes_only6`/`only6` 下直接抑制 `AAAA` 且零上游探测泄漏；Mihomo 不可用时严格故障关闭返回 `SERVFAIL`）。
   - 关闭 `AUTO_FORWARD=no` 时：自动改走加密 DNSSEC 通道获取真实 IP。
7. **内置 `direct.txt`（大陆常用域名库）**：走本地国内递归通道（受 `CN_FALLBACK` 控制）。
8. **未知域名动态分类**：
   - 非 `A`/`AAAA` 查询直接走加密 DNSSEC 通道。
   - `A` 与 `AAAA` 查询先经国内通道查询 `A` 记录，按 `cncidr.txt` 分类。分类查询失败时，`CN_FALLBACK=yes` 改用 DoH 重试；`no` 直接返回 `SERVFAIL`，不再请求 DoH 或 Mihomo。
     - **命中大陆 IP**：直接返回本地递归应答（遵守 `IPV6=only6` 抑制与 `CN_FALLBACK`）。
     - **非大陆 IP**：丢弃明文结果。当 `AUTO_FORWARD=no` 时走加密 DNSSEC 返回真实 IP；启用 `AUTO_FORWARD` 且 `AUTO_FORWARD_CHECK=yes`（默认）时，先经加密 DNSSEC 验证记录存在后再向 Mihomo 请求 Fake-IP（失败则复用已验证真实应答并将 TTL 钳制为 5 秒）；当 `AUTO_FORWARD_CHECK=no` 时直接转发 Mihomo，失败再降级加密 DNSSEC。

VelaDNS 不缓存 Fake-IP。DNSSEC 校验失败时返回无应答记录的 `SERVFAIL`。`AUTO_FORWARD_CHECK=no` 跳过额外的存在性检查，Mihomo 可能给未经验证的域名分配 Fake-IP。若分类时已经从 DoH 得到否定应答，则尊重该结果：`NXDOMAIN` 表示整个域名不存在，`A` 查询的 NODATA 则不影响 `AAAA` 查询。

`:5304` 拒绝 `ANY`，在 `IPV6=no` 时抑制 `AAAA`，对私有域名和受保护的反向查询返回 `NXDOMAIN`。其余请求直接走加密 DNSSEC 通道，不应用本地 Hosts、分流规则或 `SHUFFLE`。

## 快速开始

不接入 Mihomo 的真实 IP 分流模式（国内解析和分类仍使用明文递归）：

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

Mihomo Fake-IP 模式：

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

服务启动时会把自身的 `nofile` 软限制提升至运行环境允许的硬限制，不修改宿主机设置。如需限制文件描述符数量，请设置容器的 `nofile` 硬限制。TCP 监听队列和 UDP 接收缓冲区由内核的 `somaxconn` 和 `rmem_max` 控制。

## 配置

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `AUTO_FORWARD` | `no` | `no` 或 Mihomo TCP DNS `host[:port]`（默认端口 `53`） |
| `AUTO_FORWARD_CHECK` | `yes` | `yes`（先经 DNSSEC 验证境外记录存在再取 Fake-IP）或 `no`（跳过预检低延迟直转，失败再回退加密解析） |
| `CN_FALLBACK` | `yes` | `yes`（国内递归 `libunbound` 失败时回退加密 DoH）或 `no`（严格故障关闭返回 `SERVFAIL`） |
| `IPV6` | `yes_only6` | `no`、`yes`、`only6`、`yes_only6` 或 `raw` |
| `SHUFFLE` | `no` | `yes` 原地打乱 `:53` 的地址记录顺序。`lite` 还会在 `DO=0`、应答完整且无签名时拉平 CNAME 并移除多余段，取地址与别名中最短的 TTL。 |
| `LOG_LEVEL` | `warn` | `debug`、`info`、`warn` 或 `error` |

同时支持高级内部覆盖变量（`VELADNS_DATA_DIR`、`VELADNS_DEFAULTS_DIR`、`VELADNS_RULES_DIR`、`VELADNS_TRUST_ANCHOR`、`VELADNS_LISTEN_ADDR`、`VELADNS_MAIN_PORT`、`VELADNS_SECURE_PORT`、`VELADNS_METRICS_PORT`）。

### `IPV6` 模式说明

| 模式 | 国内 `AAAA` | 境外 / Proxy `AAAA` |
| --- | --- | --- |
| `no` | 抑制（空 `NOERROR`） | 抑制（空 `NOERROR`） |
| `yes` | 放行 | 启用 `AUTO_FORWARD` 时放行返回 Fake-IPv6；关闭时抑制 |
| `only6` | 仅当域名无 `A` 记录时放行 | 仅纯 IPv6 域名放行（启用 `AUTO_FORWARD` 时 `proxy` 域名直接抑制） |
| `yes_only6`（默认） | 放行 | 仅纯 IPv6 域名放行（启用 `AUTO_FORWARD` 时 `proxy` 域名直接抑制） |
| `raw` | 原样放行 | 原样放行（按 `AUTO_FORWARD` 返回真实 IPv6 或 Fake-IPv6） |

静态 Hosts 不探测 IPv4。`realip.txt` 始终走 DoH，`only6`、`yes_only6` 的 `A` 记录探测也不例外；在 `yes` 模式下，即使没有接入 Mihomo，仍会放行这些域名的真实 `AAAA`。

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
- `veladns_component_up`
- `veladns_doh_upstream_*`

## 自定义规则与静态 Hosts

`/data/hosts.txt` 支持标准 hosts 语法（自动生成 IPv4 与 IPv6 反向 `PTR` 记录）：

```text
192.168.1.1 router.lan
fd00::10 nas.home.arpa nas
```

`/data/direct.txt`、`/data/realip.txt` 与 `/data/proxy.txt` 支持以下域名规则语法：

```text
domain:example.com
full:www.example.com
keyword:example
regexp:^api[0-9]+\.example\.com$
```

启动时，可写卷会从 `/etc/veladns/defaults` 补齐缺少的文件；只读卷直接在内存中加载相应默认值，没有默认值则使用空表。已有文件优先，空文件也不会被覆盖。

VelaDNS 不对规则文件和正则表达式设固定字节上限。热加载大文件时，需为新旧两份规则表预留内存。保存后约 200 ms 热加载，不回写文件。非法行会被跳过并告警。条目全部非法时，启动只将对应表置空，热加载则保留上一次有效快照。清空或删除文件会清空对应表。

## 本地构建与测试

使用 `mise`（`github:cross-tools/clang-cross`）+ `vcpkg` 全静态 musl 构建：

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
