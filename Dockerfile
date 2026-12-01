# syntax=docker/dockerfile:1.7

ARG ALPINE_VERSION=3.24
ARG ALPINE_MIRROR=
ARG VELADNS_VERSION=6.0.0

FROM alpine:${ALPINE_VERSION} AS cpp-builder

ARG ALPINE_MIRROR
ARG VELADNS_VERSION

RUN if [ -n "$ALPINE_MIRROR" ]; then \
      sed -i "s|https://dl-cdn.alpinelinux.org/alpine|$ALPINE_MIRROR|g" /etc/apk/repositories; \
    fi \
    && apk add --no-cache \
      asio-dev \
      cmake \
      curl-dev \
      g++ \
      openssl-dev \
      pkgconf \
      samurai \
      unbound-dev

WORKDIR /src
COPY CMakeLists.txt ./
COPY src/ src/

RUN set -eux; \
    cmake -S . -B /build -G Ninja \
      -DCMAKE_MAKE_PROGRAM=samu \
      -DCMAKE_BUILD_TYPE=Release \
      -DVELADNS_ENABLE_TESTS=OFF \
      -DVELADNS_WARNINGS_AS_ERROR=ON \
      -DVELADNS_VERSION="${VELADNS_VERSION}"; \
    cmake --build /build -j"$(nproc)"; \
    mkdir -p /out; \
    cp /build/veladns /out/veladns; \
    strip -s /out/veladns; \
    /out/veladns version | grep -Fx "${VELADNS_VERSION}"

FROM --platform=$BUILDPLATFORM alpine:${ALPINE_VERSION} AS rules-downloader

ARG ALPINE_MIRROR
ARG RULES_VERSION=202607232250
ARG RULES_SHA256=831c3105a7cf3fc7b03f155769a4a9d1627f05ebbda00ba0da15883540a16379
ARG CLASH_RULES_COMMIT=887d83dd2e6e261c8ee660842639839e52b3ccaa
ARG CNCIDR_SHA256=2971f17f525852241aa4d9e104c8cb414e23e2ac81ec01a7118e12ed5048cd13

RUN if [ -n "$ALPINE_MIRROR" ]; then \
      sed -i "s|https://dl-cdn.alpinelinux.org/alpine|$ALPINE_MIRROR|g" /etc/apk/repositories; \
    fi \
    && apk add --no-cache ca-certificates curl unzip

COPY .test-assets/ /vendor/

RUN set -eux; \
    mkdir -p /out /tmp/rules; \
    if [ -s /vendor/rules.zip ]; then \
      cp /vendor/rules.zip /tmp/rules.zip; \
    else \
      curl -fsSL --retry 5 \
        "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/${RULES_VERSION}/rules.zip" \
        -o /tmp/rules.zip; \
    fi; \
    echo "${RULES_SHA256}  /tmp/rules.zip" | sha256sum -c -; \
    unzip -j /tmp/rules.zip proxy-list.txt -d /tmp/rules; \
    cp /tmp/rules/proxy-list.txt /out/proxy.txt; \
    printf '%s\n' \
      'full:dns.google' \
      'full:cloudflare-dns.com' >> /out/proxy.txt; \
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
      /tmp/cncidr.yaml > /out/cncidr.txt; \
    test -s /out/proxy.txt; \
    test -s /out/cncidr.txt

FROM alpine:${ALPINE_VERSION} AS runtime-root

ARG ALPINE_MIRROR
ARG VELADNS_VERSION

RUN if [ -n "$ALPINE_MIRROR" ]; then \
      sed -i "s|https://dl-cdn.alpinelinux.org/alpine|$ALPINE_MIRROR|g" /etc/apk/repositories; \
    fi \
    && apk add --no-cache \
      ca-certificates \
      dnssec-root \
      libcurl \
      libgcc \
      libstdc++ \
      tini \
      tzdata \
      unbound-libs \
    && ln -snf /usr/share/zoneinfo/Asia/Shanghai /etc/localtime \
    && printf '%s\n' 'Asia/Shanghai' > /etc/timezone \
    && mkdir -p /etc/veladns/defaults /usr/share/veladns/rules /data

COPY --from=cpp-builder --chmod=0755 /out/veladns /usr/local/bin/veladns
COPY --from=rules-downloader /out/ /usr/share/veladns/rules/
COPY config/defaults/ /etc/veladns/defaults/

RUN /usr/local/bin/veladns version | grep -Fx "${VELADNS_VERSION}" \
    && test -s /usr/share/dnssec-root/trusted-key.key

FROM scratch

ARG VELADNS_VERSION=6.0.0

LABEL org.opencontainers.image.title="VelaDNS" \
      org.opencontainers.image.description="Fail-closed anti-pollution split DNS for RouterOS and Mihomo" \
      org.opencontainers.image.source="https://github.com/hyird/VelaDNS" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VELADNS_VERSION}" \
      io.veladns.image.filesystem-layers="1"

# Squash the prepared Alpine root into one final filesystem layer.
COPY --from=runtime-root / /

ENV AUTO_FORWARD=no \
    LOG_LEVEL=warn

VOLUME ["/data"]
EXPOSE 53/udp 53/tcp 5304/udp 5304/tcp 5308/tcp

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/veladns"]
