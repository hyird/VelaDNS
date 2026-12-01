# VelaDNS

English | [简体中文](README.zh-CN.md)

VelaDNS is a single-process, C++20 Share-Nothing fail-closed split DNS server for RouterOS, Mihomo, and Linux container hosts.

## Architecture

- **Homogeneous Share-Nothing Workers**: Every worker thread owns one single-owner standalone Asio `io_context` (`ASIO_CONCURRENCY_HINT_UNSAFE_IO`) and binds `:53` (UDP/TCP), `:5304` (UDP/TCP), and `:5308` (HTTP) via `SO_REUSEPORT`. There are no special workers.
- **In-Process `libunbound` + Asio Coroutines**: Each worker embeds private validating (`validator iterator`) and recursive (`iterator`) `libunbound` contexts bridged via `ub_fd()` and `ub_resolve_async()`.
- **Tiered Staggered-Hedging HTTP/2 DoH Bridge**: Each worker runs a private loopback DoH bridge backed by `libcurl` `curl_multi` (HTTP/2 multiplexing) with strict trust tiers, staggered intra-tier hedging, exponential backoff, and non-blocking async half-open recovery probes.
- **Lock-Free Rule Hot Reload**: The coordinator thread watches `/data/direct.txt` and `/data/proxy.txt` via Linux `inotify` (200 ms debounce), sanitizes and compiles immutable `domain_matcher` snapshots off worker threads, and publishes them atomically to every worker's cache-line-aligned mailbox.
- **Zero Runtime Disk Writes**: DNSSEC trust anchors are read from `/usr/share/dnssec-root/trusted-key.key` in memory; only user-edited `/data/{direct,proxy}.txt` are touched when sanitized.

```mermaid
flowchart LR
    client["Client (:53 UDP/TCP)"] --> worker["Homogeneous Share-Nothing Worker (SO_REUSEPORT)"]
    mihomo_real["Mihomo Real DNS (:5304 UDP/TCP)"] --> worker
    prom["Metrics / Health (:5308 HTTP)"] --> worker
    worker --> rules["Zero-Alloc Rule Snapshot (direct / proxy)"]
    worker --> rec["Private libunbound (recursive CN classifier)"]
    worker --> sec["Private libunbound (DNSSEC validator) + LRU Cache"]
    sec --> doh["Private Loopback DoH Bridge (libcurl HTTP/2)"]
    worker --> af["Optional Mihomo TCP Forwarder + Circuit Breaker"]
```

## Request Flow

Requests on `:53` are evaluated strictly in order:

1. Reject `AAAA` and `HTTPS` (`NOERROR` empty), `ANY` (`REFUSED`), and private domains (`NXDOMAIN`).
2. Match `direct.txt` -> encrypted, DNSSEC-validated real answer.
3. Match `proxy.txt` (user + bundled) -> Mihomo TCP forwarder only (`SERVFAIL` when unavailable or disabled; never falls back to real IP).
4. Unknown domain -> non-`A` queries go directly to the encrypted DNSSEC resolver; `A` queries classify via recursive `libunbound` against `cncidr.txt`:
   - Mainland CN IP -> return directly.
   - Non-CN -> discard plaintext reply, re-resolve via encrypted DNSSEC validator; if valid `A` and `AUTO_FORWARD` is enabled, query Mihomo (on failure reuse validated real reply clamped to 5 s TTL).

Fake-IP is never cached. DNSSEC bogus failures always return `SERVFAIL` (`ANCOUNT=0`). `NXDOMAIN` and NODATA are never converted to fake-IP.

## Quick Start

Secure real-IP mode:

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

Mihomo fake-IP mode:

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

See also [docker-compose.yml](docker-compose.yml) and [routeros/install.rsc](routeros/install.rsc).

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `AUTO_FORWARD` | `no` | `no` or Mihomo TCP DNS `host[:port]` (default port `53`) |
| `LOG_LEVEL` | `warn` | `debug`, `info`, `warn`, or `error` |
| `VELADNS_WORKERS` | `clamp(cpus, 1, 4)` | Number of homogeneous Share-Nothing workers (`1`–`32`) |

### DoH Trust Tiers

| Tier | Upstreams | Budget | Stagger |
| --- | --- | --- | --- |
| Tier 1 (when `AUTO_FORWARD` enabled) | `nextdns-via-auto-forward`, `quad9-via-auto-forward`, `cloudflare-via-auto-forward` | 2.5 s | 500 ms |
| Tier 2 (direct fallback) | `cloudflare`, `360` | Remaining of 5 s | 150 ms |

## Ports & Observability

| Port | Protocol | Role |
| --- | --- | --- |
| `53` | UDP/TCP | Client-facing split DNS |
| `5304` | UDP/TCP | Encrypted DNSSEC real-IP listener for Mihomo |
| `5308` | HTTP | `/metrics`, `/livez`, `/readyz`, `/dependencies` (restrict to trusted hosts) |

Manual functional health check:

```sh
docker exec veladns /usr/local/bin/veladns healthcheck
```

Prometheus metric families exported at `http://127.0.0.1:5308/metrics`:

- `veladns_queries_total`, `veladns_query_errors_total`, `veladns_query_canceled_total`, `veladns_queries_in_flight`, `veladns_query_duration_milliseconds_*`
- `veladns_decisions_total`
- `veladns_circuit_*`
- `veladns_component_up`, `veladns_workers_total`
- `veladns_doh_upstream_*`

## Custom Rules

`/data/direct.txt` and `/data/proxy.txt` support:

```text
domain:example.com
full:www.example.com
keyword:example
regexp:^api[0-9]+\.example\.com$
```

Changes are hot-reloaded in place after a 200 ms debounce without restarting the process. Comments and invalid lines are sanitized; if an edit contains only invalid rules, the previous valid content is restored automatically.

## Build & Test

Static musl build via `mise` (`github:cross-tools/clang-cross`) + `vcpkg`:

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

System-package sanitizer build:

```sh
cmake -S . -B build-asan -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DVELADNS_USE_VCPKG=OFF \
  -DVELADNS_ENABLE_TESTS=ON \
  -DVELADNS_ENABLE_SANITIZERS=ON
cmake --build build-asan -j"$(nproc)"
ctest --test-dir build-asan --output-on-failure
```

Container image & integration test:

```sh
docker build -t veladns:test .
sh tests/integration.sh veladns:test
```

Third-party libraries and rule licenses are documented in [THIRD_PARTY.md](THIRD_PARTY.md).
