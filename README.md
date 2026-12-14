# VelaDNS

English | [简体中文](README.zh-CN.md)

VelaDNS is a single-process, C++20 single-reactor anti-pollution split DNS server for RouterOS, Mihomo, and Linux container hosts.

## Architecture

- **Single-Reactor Lock-Free Architecture**: One standalone Asio `io_context` (`ASIO_CONCURRENCY_HINT_UNSAFE_IO`) on the main thread drives `:53` (UDP/TCP), `:5304` (UDP/TCP), `:5308` (HTTP), the DoH bridge, `inotify` rule hot-reloading, and signals. VelaDNS sets no fixed cap on in-flight UDP queries or TCP clients. Capacity depends on available memory, file descriptors, kernel socket queues, and upstream throughput.
- **Independent resolver caches**: The validating DoH and plaintext recursive channels each have their own LRU cache, coalesce concurrent lookups and prefetch at 10% remaining TTL. Both use the same `libunbound` limits: 600 s for positive records, 60 s for negative records and up to 1 h of stale fallback with a 30 s reply TTL.
- **Tiered Staggered-Hedging HTTP/2 DoH Bridge**: Loopback DoH bridge backed by `libcurl` `curl_multi` (HTTP/2 multiplexing) with strict trust tiers, staggered intra-tier hedging, unified circuit-breaker exponential backoff, and non-blocking async half-open recovery probes.
- **Persistent Pipelined TCP Forwarding**: Mihomo `AUTO_FORWARD` and DoH bootstrap share persistent RFC 7766 TCP connections with DNS Transaction ID pipelining, automatic reconnect, and backoff circuit breaking.
- **Domain rules and static hosts**: Bundled `direct.txt` and `proxy.txt` load once at startup. A reverse-label trie matches whole DNS labels. Port `:53` reuses name-based rule decisions, not Fake-IP answers or IP classifications. Changes to `/data/{hosts,direct,realip,proxy}.txt` reload via `inotify` after 200 ms and invalidate those decisions without rewriting the files.
- **Read-only operation**: DNSSEC trust anchors are loaded from `/usr/share/dnssec-root/trusted-key.key`. A writable `/data` is optional.

```mermaid
flowchart LR
    client["Client (:53 UDP/TCP)"] --> server["Single-Thread Asio Server"]
    mihomo_real["Mihomo Real DNS (:5304 UDP/TCP)"] --> server
    prom["Metrics / Health (:5308 HTTP)"] --> server
    server --> router["DNS Router (dns_router)"]
    router --> hosts["Static Hosts + PTR (/data/hosts.txt)"]
    router --> rules["3-Tier Rules (realip / direct / proxy) + Bundled CN & Proxy"]
    router --> rec["Domestic Channel (libunbound recursive + LRU + Singleflight)"]
    router --> sec["Secure Channel (libunbound DNSSEC + LRU + Singleflight)"]
    sec --> doh["Loopback DoH Bridge (libcurl HTTP/2)"]
    router --> af["Optional Mihomo Persistent TCP Pipelining + Circuit Breaker"]
```

## Request Flow

Requests on `:53` are evaluated strictly in order:

1. **Protocol & `IPV6=no` pre-filter**: Reject `ANY` (`REFUSED`), `HTTPS` (`NOERROR` empty), and `AAAA` when `IPV6=no` (`NOERROR` empty).
2. **`/data/hosts.txt`**: Match local static `A`/`AAAA` mappings and auto-generated IPv4/IPv6 reverse `PTR` records (returns `NOERROR` NODATA when a host exists without the requested address family).
3. **Private & RFC 6761 Anti-Leak Filter**: Reject internal domains (`localhost`, `local`, `localdomain`, `lan`, `home.arpa`, `internal`, `corp`, `home`, `onion`, `invalid`), RFC 1918/6303/CGNAT/ULA/Link-Local/Doc reverse PTRs, and Mihomo Fake-IP reverse PTRs (`198.18.0.0/15`, `fc00::/7`) locally as `NXDOMAIN`.
4. **`/data/realip.txt`**: Force encrypted DNSSEC-validated real IP resolution (bypasses both domestic recursion and Mihomo Fake-IP).
5. **`/data/direct.txt`**: Force local domestic recursive `libunbound` resolution for domestic CDN accuracy (with optional `CN_FALLBACK` to encrypted DoH); takes precedence over bundled `proxy.txt`.
6. **`proxy.txt` (user `/data/proxy.txt` + bundled `proxy.txt`)**:
   - When `AUTO_FORWARD` is enabled: forward strictly to Mihomo (with `yes_only6`/`only6` dropping `AAAA` locally with zero upstream leak; fails closed with `SERVFAIL` if Mihomo is unavailable).
   - When `AUTO_FORWARD=no`: resolve via the encrypted DNSSEC channel for real IPs.
7. **Bundled `direct.txt`**: Match mainland CN domain list via the domestic recursive channel (`CN_FALLBACK` applies).
8. **Unknown Domains**:
   - Non-`A`/`AAAA` queries go directly to the encrypted DNSSEC channel.
   - `A` and `AAAA` queries use a domestic `A` lookup to classify against `cncidr.txt`. If that lookup fails, `CN_FALLBACK=yes` retries via DoH; `no` returns `SERVFAIL` without contacting DoH or Mihomo.
     - **Domestic CN**: return local recursive answer directly (honoring `IPV6=only6` suppression and `CN_FALLBACK`).
     - **Overseas / Non-CN**: discard plaintext results. With `AUTO_FORWARD=no`, resolve via encrypted DNSSEC. With `AUTO_FORWARD` enabled and `AUTO_FORWARD_CHECK=yes` (default), verify existence via encrypted DNSSEC first before asking Mihomo for Fake-IP (falling back to the validated real answer clamped to 5 s TTL on Mihomo outage); with `AUTO_FORWARD_CHECK=no`, forward directly to Mihomo and fall back to encrypted DNSSEC on outage.

VelaDNS never caches Fake-IP. A DNSSEC validation failure returns `SERVFAIL` with no answers. `AUTO_FORWARD_CHECK=no` skips the extra existence check, so Mihomo can assign a Fake-IP to an unchecked name. A negative answer already obtained via DoH still takes precedence: `NXDOMAIN` applies to the whole name, while `A` NODATA leaves `AAAA` eligible.

`:5304` refuses `ANY`, suppresses `AAAA` when `IPV6=no` and returns `NXDOMAIN` for private names and protected reverse lookups. Other requests go straight to the validating DoH channel, without local Hosts, split rules or `SHUFFLE`.

## Quick Start

Real-IP split DNS without Mihomo (domestic lookups and classification still use plaintext recursion):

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

Mihomo Fake-IP mode:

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

The server raises its own soft `nofile` limit to the hard limit supplied by the runtime. It does not change host settings. To constrain open descriptors, set the container's hard `nofile` limit. TCP accept queues and UDP receive buffers follow the kernel's `somaxconn` and `rmem_max` settings.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `AUTO_FORWARD` | `no` | `no` or Mihomo TCP DNS `host[:port]` (default port `53`) |
| `AUTO_FORWARD_CHECK` | `yes` | `yes` (validate overseas record existence via DNSSEC before Fake-IP) or `no` (low-latency direct forward with encrypted fallback on outage) |
| `CN_FALLBACK` | `yes` | `yes` (fall back to encrypted DoH when domestic recursive `libunbound` fails) or `no` (fail closed with `SERVFAIL`) |
| `IPV6` | `yes_only6` | `no`, `yes`, `only6`, `yes_only6`, or `raw` |
| `SHUFFLE` | `no` | `yes` shuffles `:53` address answers in place. `lite` also flattens CNAMEs and removes extra sections from complete, unsigned `DO=0` answers, using the shortest address or alias TTL. |
| `LOG_LEVEL` | `warn` | `debug`, `info`, `warn`, or `error` |

Advanced path/listener overrides (`VELADNS_DATA_DIR`, `VELADNS_DEFAULTS_DIR`, `VELADNS_RULES_DIR`, `VELADNS_TRUST_ANCHOR`, `VELADNS_LISTEN_ADDR`, `VELADNS_MAIN_PORT`, `VELADNS_SECURE_PORT`, `VELADNS_METRICS_PORT`) are also supported for custom host deployments.

### `IPV6` Modes

| Mode | Domestic `AAAA` | Overseas / Proxy `AAAA` |
| --- | --- | --- |
| `no` | Suppressed (`NOERROR` empty) | Suppressed (`NOERROR` empty) |
| `yes` | Allowed | Forwarded for Fake-IPv6 when `AUTO_FORWARD` enabled; suppressed when `AUTO_FORWARD=no` |
| `only6` | Allowed only when domain has no `A` record | Allowed only for IPv6-only domains (`proxy` drops `AAAA` when `AUTO_FORWARD` enabled) |
| `yes_only6` (default) | Allowed | Allowed only for IPv6-only domains (`proxy` drops `AAAA` when `AUTO_FORWARD` enabled) |
| `raw` | Allowed (unfiltered) | Allowed (real or Fake-IPv6 depending on `AUTO_FORWARD`) |

Static Hosts bypass IPv4 probing. `realip.txt` always uses DoH, including for the `A` probe in `only6` and `yes_only6`; `yes` allows real `AAAA` for these names even without Mihomo.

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
- `veladns_component_up`
- `veladns_doh_upstream_*`

## Custom Rules & Static Hosts

`/data/hosts.txt` uses standard hosts syntax (auto-generating IPv4 and IPv6 reverse `PTR` records):

```text
192.168.1.1 router.lan
fd00::10 nas.home.arpa nas
```

`/data/direct.txt`, `/data/realip.txt`, and `/data/proxy.txt` support:

```text
domain:example.com
full:www.example.com
keyword:example
regexp:^api[0-9]+\.example\.com$
```

At startup, missing files are seeded from `/etc/veladns/defaults` on writable volumes. On a read-only volume, missing files use those defaults in memory, or an empty table if no default exists. Existing files, including empty files, take precedence.

VelaDNS imposes no fixed byte limit on rule files or regular expressions. Large updates need enough memory for both the current and replacement tables. Edits reload after 200 ms without rewriting the file. Invalid lines produce warnings. If all entries are invalid, the table starts empty at startup or keeps its last good snapshot on reload. Emptying or deleting a file clears its table.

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
