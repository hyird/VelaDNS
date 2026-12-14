# syntax=docker/dockerfile:1.7

ARG ALPINE_VERSION=3.24
ARG ALPINE_MIRROR=
ARG CLANG_CROSS_RELEASE=20261007

FROM --platform=$BUILDPLATFORM alpine:${ALPINE_VERSION} AS assets

ARG ALPINE_MIRROR
ARG RULES_VERSION=202607232250
ARG RULES_SHA256=831c3105a7cf3fc7b03f155769a4a9d1627f05ebbda00ba0da15883540a16379
ARG CLASH_RULES_COMMIT=887d83dd2e6e261c8ee660842639839e52b3ccaa
ARG CNCIDR_SHA256=2971f17f525852241aa4d9e104c8cb414e23e2ac81ec01a7118e12ed5048cd13

RUN if [ -n "$ALPINE_MIRROR" ]; then \
      sed -i "s|https://dl-cdn.alpinelinux.org/alpine|$ALPINE_MIRROR|g" /etc/apk/repositories; \
    fi \
    && apk add --no-cache \
      ca-certificates \
      curl \
      dnssec-root \
      tzdata \
      unzip

COPY .test-assets/ /vendor/
COPY config/defaults/ /defaults/

RUN set -eux; \
    mkdir -p \
      /out/data \
      /out/etc/ssl/certs \
      /out/etc/veladns/defaults \
      /out/usr/local/bin \
      /out/usr/share/dnssec-root \
      /out/usr/share/veladns/rules \
      /out/usr/share/zoneinfo/Asia \
      /tmp/rules; \
    cp /etc/ssl/certs/ca-certificates.crt /out/etc/ssl/certs/ca-certificates.crt; \
    cp /usr/share/dnssec-root/trusted-key.key /out/usr/share/dnssec-root/trusted-key.key; \
    cp /usr/share/zoneinfo/Asia/Shanghai /out/usr/share/zoneinfo/Asia/Shanghai; \
    cp /usr/share/zoneinfo/Asia/Shanghai /out/etc/localtime; \
    printf '%s\n' 'Asia/Shanghai' > /out/etc/timezone; \
    cp /defaults/* /out/etc/veladns/defaults/; \
    if [ -s /vendor/rules.zip ]; then \
      cp /vendor/rules.zip /tmp/rules.zip; \
    else \
      curl -fsSL --retry 5 \
        "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/${RULES_VERSION}/rules.zip" \
        -o /tmp/rules.zip; \
    fi; \
    echo "${RULES_SHA256}  /tmp/rules.zip" | sha256sum -c -; \
    unzip -j /tmp/rules.zip direct-list.txt proxy-list.txt -d /tmp/rules; \
    cp /tmp/rules/direct-list.txt /out/usr/share/veladns/rules/direct.txt; \
    cp /tmp/rules/proxy-list.txt /out/usr/share/veladns/rules/proxy.txt; \
    printf '%s\n' \
      'full:dns.google' \
      'full:cloudflare-dns.com' >> /out/usr/share/veladns/rules/proxy.txt; \
    if [ -s /vendor/cncidr.txt ]; then \
      cp /vendor/cncidr.txt /tmp/cncidr.yaml; \
    else \
      curl -fsSL --retry 5 \
        "https://raw.githubusercontent.com/Loyalsoldier/clash-rules/${CLASH_RULES_COMMIT}/cncidr.txt" \
        -o /tmp/cncidr.yaml; \
    fi; \
    echo "${CNCIDR_SHA256}  /tmp/cncidr.yaml" | sha256sum -c -; \
    sed \
      -e '/^payload:/d' \
      -e 's/^[[:space:]]*-[[:space:]]*//' \
      -e "s/^'//" \
      -e "s/'[[:space:]]*$//" \
      -e 's/\r$//' \
      /tmp/cncidr.yaml > /out/usr/share/veladns/rules/cncidr.txt; \
    test -s /out/etc/ssl/certs/ca-certificates.crt; \
    test -s /out/usr/share/dnssec-root/trusted-key.key; \
    test -s /out/usr/share/veladns/rules/direct.txt; \
    test -s /out/usr/share/veladns/rules/proxy.txt; \
    test -s /out/usr/share/veladns/rules/cncidr.txt

FROM --platform=$BUILDPLATFORM ubuntu:24.04 AS binary-builder

ARG TARGETPLATFORM
ARG CLANG_CROSS_RELEASE

WORKDIR /src
COPY .prebuilt/ /prebuilt/
COPY CMakeLists.txt vcpkg.json ./
COPY cmake/ cmake/
COPY src/ src/

RUN set -eux; \
    mkdir -p /out; \
    case "$TARGETPLATFORM" in \
      linux/amd64) arch_key=amd64; target_triple="x86_64-unknown-linux-musl"; triplet="x64-linux-musl"; host_triplet="x64-linux-musl" ;; \
      linux/arm64|linux/arm64/v8) arch_key=arm64; target_triple="aarch64-unknown-linux-musl"; triplet="arm64-linux-musl"; host_triplet="x64-linux" ;; \
      linux/arm/v7) arch_key=armv7; target_triple="armv7-unknown-linux-musleabihf"; triplet="arm-linux-musl"; host_triplet="x64-linux" ;; \
      *) echo "unsupported target platform: $TARGETPLATFORM" >&2; exit 1 ;; \
    esac; \
    prebuilt="/prebuilt/linux-${arch_key}/veladns"; \
    if [ -s "$prebuilt" ]; then \
      cp "$prebuilt" /out/veladns; \
      chmod 0755 /out/veladns; \
      exit 0; \
    fi; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get install -y --no-install-recommends \
      ca-certificates curl g++ gcc git linux-libc-dev make perl pkg-config tar unzip xz-utils zip; \
    rm -rf /var/lib/apt/lists/*; \
    curl -fsSL https://mise.run | sh; \
    export PATH="$HOME/.local/bin:$HOME/.local/share/mise/shims:$PATH"; \
    mise use --global cmake@latest ninja@latest \
      "github:cross-tools/clang-cross[asset_pattern=${target_triple}.tar.xz,strip_components=0,bin_path=${target_triple}/bin]@${CLANG_CROSS_RELEASE}"; \
    export VELADNS_MUSL_ROOT="$(mise where github:cross-tools/clang-cross)/${target_triple}"; \
    export VELADNS_MUSL_TARGET="${target_triple}"; \
    export PATH="$VELADNS_MUSL_ROOT/bin:$PATH"; \
    git clone --depth 1 https://github.com/microsoft/vcpkg.git /opt/vcpkg; \
    /opt/vcpkg/bootstrap-vcpkg.sh -disableMetrics; \
    export VCPKG_ROOT=/opt/vcpkg; \
    export VCPKG_FORCE_SYSTEM_BINARIES=1; \
    export VCPKG_MAX_CONCURRENCY="$(nproc)"; \
    cmake -S /src -B /build -G Ninja \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE=ON \
      -DCMAKE_COMPILE_WARNING_AS_ERROR=ON \
      -DVELADNS_ENABLE_TESTS=OFF \
      -DVCPKG_TARGET_TRIPLET="${triplet}" \
      -DVCPKG_HOST_TRIPLET="${host_triplet}" \
      -DVCPKG_CHAINLOAD_TOOLCHAIN_FILE="/src/cmake/llvm.cmake"; \
    cmake --build /build -j"$(nproc)"; \
    cp /build/veladns /out/veladns; \
    "$VELADNS_MUSL_ROOT/bin/llvm-strip" -s /out/veladns; \
    chmod 0755 /out/veladns

FROM --platform=$BUILDPLATFORM alpine:${ALPINE_VERSION} AS rootfs

COPY --from=assets /out/ /out/
COPY --from=binary-builder /out/veladns /out/usr/local/bin/veladns

FROM scratch

LABEL org.opencontainers.image.title="VelaDNS" \
      org.opencontainers.image.description="Split DNS with DNSSEC, DoH and optional Mihomo forwarding for RouterOS and Linux" \
      org.opencontainers.image.source="https://github.com/hyird/VelaDNS" \
      org.opencontainers.image.licenses="MIT" \
      io.veladns.image.filesystem-layers="1"

# Single filesystem layer containing only the full-static musl veladns binary and data assets.
COPY --from=rootfs /out/ /

ENV AUTO_FORWARD=no \
    AUTO_FORWARD_CHECK=yes \
    CN_FALLBACK=yes \
    IPV6=yes_only6 \
    SHUFFLE=no \
    LOG_LEVEL=warn \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
    TZ=Asia/Shanghai

VOLUME ["/data"]
EXPOSE 53/udp 53/tcp 5304/udp 5304/tcp 5308/tcp

ENTRYPOINT ["/usr/local/bin/veladns"]
