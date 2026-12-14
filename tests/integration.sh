#!/bin/sh
set -eu

image=${1:-veladns:test}
alpine_mirror=${TEST_ALPINE_MIRROR:-}
network="veladns-test-$$"
mock_name="veladns-mock-$$"
dns_name="veladns-under-test-$$"
client_name="veladns-client-$$"
rule_overrides=$(mktemp -d "${TMPDIR:-/tmp}/veladns-test.XXXXXXXX")

cleanup() {
  docker rm -f "$client_name" "$dns_name" "$mock_name" >/dev/null 2>&1 || true
  docker network rm "$network" >/dev/null 2>&1 || true
  rm -rf "$rule_overrides"
}
trap cleanup EXIT INT TERM

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  docker inspect -f '{{json .State}}' "$dns_name" >&2 2>/dev/null || true
  docker logs "$dns_name" >&2 || true
  docker exec "$dns_name" /usr/local/bin/veladns healthcheck >&2 2>/dev/null || true
  if [ -n "${dns_ip:-}" ]; then
    docker exec "$client_name" \
      dig +time=3 +tries=1 "@$dns_ip" dns.google A >&2 2>/dev/null || true
  fi
  exit 1
}

docker network create "$network" >/dev/null
printf 'full:dns.google\nfull:cloudflare-dns.com\n' >"$rule_overrides/proxy.txt"

mkdir -p "$rule_overrides/data"
printf '192.168.50.10 nas.lan\nfd00::50 nas.lan\n' >"$rule_overrides/data/hosts.txt"
printf 'full:realip-only.test\ndomain:msftncsi.com\nfull:www.msftconnecttest.com\n' >"$rule_overrides/data/realip.txt"
printf 'full:doh.pub\n' >"$rule_overrides/data/direct.txt"
printf '# keep my comment\nfull:fakeip-first.test\nfull:www.wikipedia.org\n' \
  >"$rule_overrides/data/proxy.txt"

docker image inspect -f '{{json .Config.Healthcheck}}' "$image" \
  | grep -qx 'null' \
  || fail "image unexpectedly defines a Docker health check"

# Model a Mihomo DNS service on a custom port.
docker run -d \
  --name "$mock_name" \
  --network "$network" \
  -e "ALPINE_MIRROR=$alpine_mirror" \
  alpine:3.24 \
  sh -c 'set -eu
    if [ -n "$ALPINE_MIRROR" ]; then
      sed -i "s|https://dl-cdn.alpinelinux.org/alpine|$ALPINE_MIRROR|g" /etc/apk/repositories
    fi
    apk add --no-cache dnsmasq >/dev/null
    exec dnsmasq --keep-in-foreground --no-resolv --no-hosts \
      --port=5353 --log-facility=- --address=/#/198.18.0.42 --address=/#/fdfe:dcba:9876::42' >/dev/null

mock_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$mock_name")

# 1. Start with IPV6=yes to exercise Fake-IPv6 alongside core split-routing.
docker run -d \
  --name "$dns_name" \
  --network "$network" \
  -v "$rule_overrides/proxy.txt:/usr/share/veladns/rules/proxy.txt:ro" \
  -v "$rule_overrides/data:/data" \
  -e "AUTO_FORWARD=$mock_ip:5353" \
  -e IPV6=yes \
  -e LOG_LEVEL=info \
  "$image" >/dev/null

dns_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$dns_name")

# Verify pure FROM scratch image ships no shell inside the runtime container.
if docker exec "$dns_name" /bin/sh -c true >/dev/null 2>&1; then
  fail "scratch image unexpectedly contains /bin/sh"
fi

docker run -d \
  --name "$client_name" \
  --network "$network" \
  -e "ALPINE_MIRROR=$alpine_mirror" \
  alpine:3.24 \
  sh -c 'if [ -n "$ALPINE_MIRROR" ]; then
      sed -i "s|https://dl-cdn.alpinelinux.org/alpine|$ALPINE_MIRROR|g" /etc/apk/repositories
    fi
    apk add --no-cache bind-tools >/dev/null && sleep 3600' >/dev/null

ready=0
i=0
while [ "$i" -lt 40 ]; do
  if docker exec "$client_name" dig +time=1 +tries=1 +short "@$dns_ip" doh.pub A \
      | grep -Eq '^[0-9]+\.'; then
    ready=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
[ "$ready" -eq 1 ] || fail "VelaDNS did not become ready"

# Hosts A, AAAA, and auto reverse PTR lookup.
hosts_aaaa=$(docker exec "$client_name" dig +time=2 +tries=1 +short "@$dns_ip" nas.lan AAAA)
[ "$hosts_aaaa" = 'fd00::50' ] || fail "hosts.txt AAAA lookup failed: $hosts_aaaa"
hosts_a=$(docker exec "$client_name" dig +time=2 +tries=1 +short "@$dns_ip" nas.lan A)
printf '%s\n' "$hosts_a" | grep -qx '192.168.50.10' \
  || fail "hosts.txt A lookup failed: $hosts_a"
hosts_ptr=$(docker exec "$client_name" dig +time=2 +tries=1 +short "@$dns_ip" -x 192.168.50.10)
printf '%s\n' "$hosts_ptr" | grep -qx 'nas.lan.' \
  || fail "hosts.txt PTR lookup failed: $hosts_ptr"

# Private domain and Fake-IP PTRs return NXDOMAIN without leaking upstream.
fakeip_ptr=$(docker exec "$client_name" dig +time=2 +tries=1 "@$dns_ip" -x 198.18.0.42 +noall +comments || true)
printf '%s\n' "$fakeip_ptr" | grep -q 'status: NXDOMAIN' \
  || fail "Fake-IP reverse PTR was not blocked locally: $fakeip_ptr"

# realip.txt returns validated real IP even with AUTO_FORWARD enabled.
realip_answer=$(docker exec "$client_name" dig +time=3 +tries=1 +short "@$dns_ip" www.msftconnecttest.com A)
[ -n "$realip_answer" ] || fail "realip.txt domain returned no A record"
printf '%s\n' "$realip_answer" | grep -q '198\.18\.0\.42' \
  && fail "realip.txt domain leaked into fake-IP mode"

# Unknown mainland vs overseas classification.
cn_answer=$(docker exec "$client_name" dig +time=3 +tries=1 +short "@$dns_ip" www.12306.cn A)
[ -n "$cn_answer" ] || fail "mainland domain returned no A record"
printf '%s\n' "$cn_answer" | grep -q '198\.18\.0\.42' \
  && fail "mainland domain was incorrectly sent to fake-IP"

global_answer=$(docker exec "$client_name" dig +time=3 +tries=1 +short "@$dns_ip" www.google.com A)
printf '%s\n' "$global_answer" | grep -qx '198.18.0.42' \
  || fail "global domain did not use validated Mihomo fake-IP"

# Proxy mapping goes directly to Mihomo without real DNS lookup.
fakeip_first_answer=$(docker exec "$client_name" \
  dig +time=3 +tries=1 +short "@$dns_ip" fakeip-first.test A)
printf '%s\n' "$fakeip_first_answer" | grep -qx '198.18.0.42' \
  || fail "proxy domain did not reach Mihomo directly: $fakeip_first_answer"

# Rule files hot-reload non-destructively in-process without modifying comments or invalid lines on disk.
veladns_pid_before_reload=$(docker inspect -f '{{.State.Pid}}' "$dns_name")
printf '# keep my comment\nfull:fakeip-first.test\nfull:www.wikipedia.org\nfull:hot-reload.test\nfull:bad domain\n' \
  >"$rule_overrides/data/.proxy.tmp"
mv -f "$rule_overrides/data/.proxy.tmp" "$rule_overrides/data/proxy.txt"
hot_reload_answer=
i=0
while [ "$i" -lt 10 ]; do
  candidate=$(docker exec "$client_name" \
    dig +time=1 +tries=1 +short "@$dns_ip" hot-reload.test A || true)
  if printf '%s\n' "$candidate" | grep -qx '198.18.0.42'; then
    hot_reload_answer=$candidate
    break
  fi
  i=$((i + 1))
  sleep 1
done
[ "$hot_reload_answer" = '198.18.0.42' ] \
  || fail "proxy rule was not hot-reloaded"
grep -qx '# keep my comment' "$rule_overrides/data/proxy.txt" \
  && grep -qx 'full:bad domain' "$rule_overrides/data/proxy.txt" \
  && grep -qx 'full:hot-reload.test' "$rule_overrides/data/proxy.txt" \
  || fail "non-destructive rule reload unexpectedly modified user file"
veladns_pid_after_reload=$(docker inspect -f '{{.State.Pid}}' "$dns_name")
[ "$veladns_pid_after_reload" = "$veladns_pid_before_reload" ] \
  || fail "VelaDNS restarted instead of hot-reloading rules"

for foreign_doh in dns.google cloudflare-dns.com; do
  proxy_answer=$(docker exec "$client_name" \
    dig +time=3 +tries=1 +short "@$dns_ip" "$foreign_doh" A)
  printf '%s\n' "$proxy_answer" | grep -qx '198.18.0.42' \
    || fail "foreign DoH domain did not use the proxy path: $foreign_doh"
done

direct_answer=$(docker exec "$client_name" dig +time=3 +tries=1 +short "@$dns_ip" doh.pub A)
[ -n "$direct_answer" ] || fail "direct domain returned no A record"
printf '%s\n' "$direct_answer" | grep -q '198\.18\.0\.42' \
  && fail "direct domain leaked into fake-IP mode"

secure_answer=$(docker exec "$client_name" dig +time=3 +tries=1 +short -p 5304 "@$dns_ip" www.google.com A)
[ -n "$secure_answer" ] || fail "secure listener returned no A record"
printf '%s\n' "$secure_answer" | grep -q '198\.18\.0\.42' \
  && fail "secure listener returned fake-IP"

dnssec_status=$(docker exec "$client_name" dig +time=8 +tries=1 "@$dns_ip" dnssec-failed.org A +noall +comments || true)
printf '%s\n' "$dnssec_status" | grep -q 'status: SERVFAIL' \
  || fail "DNSSEC failure was not preserved as SERVFAIL: $dnssec_status"
printf '%s\n' "$dnssec_status" | grep -q '198\.18\.0\.42' \
  && fail "DNSSEC failure was converted to fake-IP"

nxdomain_name="missing-$$.invalid"
nxdomain_status=$(docker exec "$client_name" dig +time=8 +tries=1 "@$dns_ip" "$nxdomain_name" A +noall +comments || true)
printf '%s\n' "$nxdomain_status" | grep -q 'status: NXDOMAIN' \
  || fail "NXDOMAIN was not preserved: $nxdomain_status"

nodata_status=$(docker exec "$client_name" dig +time=8 +tries=1 "@$dns_ip" _dmarc.example.com A +noall +comments +answer || true)
printf '%s\n' "$nodata_status" | grep -q 'status: NOERROR' \
  || fail "NODATA response did not remain NOERROR: $nodata_status"
printf '%s\n' "$nodata_status" | grep -q '198\.18\.0\.42' \
  && fail "NODATA response was converted to fake-IP"

aaaa_answer=$(docker exec "$client_name" dig +time=3 +tries=1 +short "@$dns_ip" cloudflare.com AAAA)
printf '%s\n' "$aaaa_answer" | grep -qi 'fdfe:dcba:9876::42' \
  || fail "overseas AAAA query did not return fake-IPv6: $aaaa_answer"
secure_aaaa_answer=$(docker exec "$client_name" \
  dig +time=3 +tries=1 +short -p 5304 "@$dns_ip" cloudflare.com AAAA)
[ -n "$secure_aaaa_answer" ] || fail "secure listener returned no AAAA record"

https_answer=$(docker exec "$client_name" dig +time=3 +tries=1 +short "@$dns_ip" cloudflare.com HTTPS)
[ -z "$https_answer" ] || fail "HTTPS record was not suppressed"

tcp_answer=$(docker exec "$client_name" dig +tcp +time=3 +tries=1 +short "@$dns_ip" doh.pub A)
[ -n "$tcp_answer" ] || fail "TCP listener returned no A record"

docker exec "$dns_name" /usr/local/bin/veladns healthcheck \
  || fail "container health check failed"

readyz=$(docker exec "$client_name" wget -q -T 3 -O - "http://$dns_ip:5308/readyz")
printf '%s\n' "$readyz" | grep -qx 'ok' \
  || fail "readyz endpoint did not return ok: $readyz"

metrics=$(docker exec "$client_name" wget -q -T 3 -O - "http://$dns_ip:5308/metrics")
printf '%s\n' "$metrics" | grep -q 'veladns_queries_total{listener="main"}' \
  || fail "main listener metrics were not exported"
printf '%s\n' "$metrics" | grep -q 'veladns_queries_total{listener="secure"}' \
  || fail "secure listener metrics were not exported"
printf '%s\n' "$metrics" | grep -q 'veladns_component_up{component="unbound_secure"} 1' \
  || fail "secure libunbound state was not exported"
printf '%s\n' "$metrics" | grep -q 'veladns_component_up{component="doh_bridge"} 1' \
  || fail "encrypted bridge state was not exported"
printf '%s\n' "$metrics" | grep -q 'veladns_circuit_state{name="auto_forward"}' \
  || fail "AUTO_FORWARD circuit state was not exported"
for decision in hosts direct realip proxy classified_domestic classified_overseas; do
  printf '%s\n' "$metrics" \
    | grep -q "veladns_decisions_total{decision=\"$decision\"}" \
    || fail "domain mapping decision $decision was not exported"
done

# Stop Mihomo. Unknown names reuse validated real responses, while proxy
# mappings fail closed. Sustained failures open the backoff circuit.
docker stop "$mock_name" >/dev/null
cached_failover_answer=$(docker exec "$client_name" \
  dig +time=3 +tries=1 +short "@$dns_ip" www.google.com A)
[ -n "$cached_failover_answer" ] || fail "cached validation result was not reused"
printf '%s\n' "$cached_failover_answer" | grep -q '198\.18\.0\.42' \
  && fail "VelaDNS cached a fake-IP response after AUTO_FORWARD stopped"

for proxy_name in www.wikipedia.org dns.google; do
  for proxy_type in A TXT; do
    proxy_failure=$(docker exec "$client_name" \
      dig +time=5 +tries=1 "@$dns_ip" "$proxy_name" "$proxy_type" +noall +comments +answer)
    printf '%s\n' "$proxy_failure" | grep -q 'status: SERVFAIL' \
      || fail "proxy domain fell back after AUTO_FORWARD stopped: $proxy_failure"
    printf '%s\n' "$proxy_failure" | grep -q 'ANSWER: 0' \
      || fail "failed proxy query contained an answer: $proxy_failure"
  done
done

failover_answer=$(docker exec "$client_name" \
  dig +time=8 +tries=1 +short "@$dns_ip" www.github.com A)
[ -n "$failover_answer" ] || fail "AUTO_FORWARD failure returned no real answer"
printf '%s\n' "$failover_answer" | grep -q '198\.18\.0\.42' \
  && fail "AUTO_FORWARD failure returned fake-IP"

circuit_opened=0
i=0
while [ "$i" -lt 24 ]; do
  docker exec "$client_name" \
    dig +time=4 +tries=1 +short "@$dns_ip" fakeip-first.test A >/dev/null 2>&1 || true
  if docker logs "$dns_name" 2>&1 | grep -q 'AUTO_FORWARD circuit opened'; then
    circuit_opened=1
    break
  fi
  i=$((i + 1))
done
[ "$circuit_opened" -eq 1 ] \
  || fail "AUTO_FORWARD circuit did not enter exponential backoff"

# After backoff expires, a half-open probe restores forwarding.
docker start "$mock_name" >/dev/null
sleep 2
recovered=0
i=0
while [ "$i" -lt 12 ]; do
  recovered_answer=$(docker exec "$client_name" \
    dig +time=3 +tries=1 +short "@$dns_ip" www.wikipedia.org A || true)
  if [ "$recovered_answer" = '198.18.0.42' ] && docker logs "$dns_name" 2>&1 | grep -q 'AUTO_FORWARD circuit recovered'; then
    recovered=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
[ "$recovered" -eq 1 ] \
  || fail "AUTO_FORWARD circuit did not report recovery"

# Invalid environment variables must fail fast at startup.
for bad_env in \
  'AUTO_FORWARD=bad:notaport' \
  'AUTO_FORWARD=bad:65536' \
  'AUTO_FORWARD=:53' \
  'AUTO_FORWARD_CHECK=maybe' \
  'CN_FALLBACK=1' \
  'IPV6=bad' \
  'SHUFFLE=random' \
  'LOG_LEVEL=verbose'; do
  if docker run --rm -e "$bad_env" "$image" >/dev/null 2>&1; then
    fail "invalid env was accepted: $bad_env"
  fi
done

# Verify clean PID 1 SIGTERM handling (exit 0 without tini).
docker stop -t 10 "$dns_name" >/dev/null
stop_exit=$(docker inspect -f '{{.State.ExitCode}}' "$dns_name")
[ "$stop_exit" -eq 0 ] \
  || fail "VelaDNS did not exit cleanly on SIGTERM as PID 1 (exit=$stop_exit)"

# Real-IP mode with only direct and proxy overrides on a read-only volume.
docker rm -f "$dns_name" >/dev/null
mkdir "$rule_overrides/readonly"
cp "$rule_overrides/data/direct.txt" "$rule_overrides/data/proxy.txt" "$rule_overrides/readonly/"
docker run -d \
  --name "$dns_name" \
  --network "$network" \
  -v "$rule_overrides/readonly:/data:ro" \
  "$image" >/dev/null
dns_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$dns_name")

ready=0
i=0
while [ "$i" -lt 40 ]; do
  if docker exec "$client_name" dig +time=1 +tries=1 +short "@$dns_ip" doh.pub A \
      | grep -Eq '^[0-9]+\.'; then
    ready=1
    break
  fi
  i=$((i + 1))
  sleep 1
done
[ "$ready" -eq 1 ] || fail "read-only real-IP mode did not become ready"

secure_mode_answer=$(docker exec "$client_name" dig +time=6 +tries=1 +short "@$dns_ip" example.com A)
[ -n "$secure_mode_answer" ] || fail "secure real-IP mode returned no A record"
printf '%s\n' "$secure_mode_answer" | grep -q '198\.18\.0\.42' \
  && fail "secure real-IP mode returned fake-IP"

for proxy_name in cloudflare-dns.com dns.google; do
  proxy_real=$(docker exec "$client_name" \
    dig +time=6 +tries=1 +short "@$dns_ip" "$proxy_name" A)
  [ -n "$proxy_real" ] || fail "proxy domain returned no real IP with AUTO_FORWARD=no: $proxy_name"
  printf '%s\n' "$proxy_real" | grep -q '198\.18\.0\.42' \
    && fail "proxy domain returned fake-IP with AUTO_FORWARD=no: $proxy_name"
done

# Default IPV6=yes_only6 suppresses AAAA for dual-stack proxy domains cleanly.
proxy_v6_suppressed=$(docker exec "$client_name" \
  dig +time=3 +tries=1 +short "@$dns_ip" dns.google AAAA)
[ -z "$proxy_v6_suppressed" ] || fail "dual-stack proxy AAAA was not suppressed under yes_only6: $proxy_v6_suppressed"

printf '%s\n' "ALL TESTS PASSED"
