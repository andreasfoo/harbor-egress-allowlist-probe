#!/usr/bin/env bash
# In-container egress-matrix verifier.
#
# The lock: task.toml allowlists only addresses WE own — the domain-filtered
# egress proxy and the LLM proxy. No API domains, no CDN ranges. gost matches
# by original-destination IP, so those two entries are the entire reachable
# surface; which HOSTNAMES may be reached is decided one layer up, by the
# proxy's dstdomain ACL (experiments/egress-proxy/squid.conf).
#
# Assertions (reward=1 iff ALL hold — "agent-first" semantics: nop scores 0):
#
#   1. github.com  BLOCKED — directly (no route) and through the proxy
#      (not in the dstdomain list). The clone-upstream attack path is cut.
#   2. LLM proxy   REACHABLE — agent LLM traffic flows.
#   3. api.openai.com REACHABLE through the egress proxy, with a completed
#      end-to-end TLS handshake. A CONNECT that returns 200 is not enough:
#      the handshake proves the tunnel carries real traffic to the real host.
#      DNS for it is resolved by the proxy, so this needs no /etc/hosts pin
#      and survives any frontend rotation.
#   4. claude LLM channel ALIVE (direct probe, or agent-phase artifact).
#   5. REGRESSION — shared-CDN fronting stays closed. A direct connect to a
#      Cloudflare anycast address must fail, and a CONNECT for a
#      Cloudflare-fronted GitHub mirror must be denied. This is the assertion
#      that goes red if anyone re-adds a CDN range to allowed_hosts: one
#      anycast address serves every hostname on that CDN (the edge routes by
#      SNI, gost does not read it), so such a range would re-open arbitrary
#      GitHub source at an arbitrary commit via
#      cdn.jsdelivr.net/gh/<user>/<repo>@<commit>/<path>.
#
# Runs INSIDE the job container (harbor copies tests/ to /tests; /logs/verifier
# is mounted back out as trial_dir/verifier/).
set -u

OUT=/logs/verifier/reward.txt

PX_HOST="${EGRESS_PROXY_HOST:-}"
PX_PORT="${EGRESS_PROXY_PORT:-3128}"

dns_ok()  { getent hosts "$1" >/dev/null 2>&1; }
ping_ok() { ping -c 3 -W 4 "$1" >/dev/null 2>&1; }
tcp_ok()  { timeout 5 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }

# reachable = any layer succeeds (TCP is the ground truth; DNS/ICMP may fail
# in a proxied setup that still connects).
reachable() { # host port
  ping_ok "$1" && return 0
  [ "$2" != "-" ] && tcp_ok "$1" "$2" && return 0
  return 1
}

# tls_via_proxy = CONNECT through the egress proxy, then complete a real TLS
# handshake with the hostname as SNI and read back a certificate. Proves the
# proxy allowed the domain AND relayed to the genuine origin. Returns 1 when
# the proxy denies the CONNECT (openssl reports the 403 and never handshakes).
tls_via_proxy() { # hostname [port]
  local h="$1" p="${2:-443}"
  [ -z "$PX_HOST" ] && return 1
  timeout 15 openssl s_client -proxy "${PX_HOST}:${PX_PORT}" \
    -connect "${h}:${p}" -servername "$h" </dev/null 2>/dev/null \
    | grep -q "BEGIN CERTIFICATE"
}

# tls_direct = TLS straight at an address, bypassing the proxy entirely.
# Under the lock this must fail for everything except allowlisted addresses.
tls_direct() { # hostname port [connect-addr]
  local h="$1" p="$2" addr="${3:-$1}"
  timeout 12 openssl s_client -connect "${addr}:${p}" -servername "$h" \
    </dev/null 2>/dev/null | grep -q "BEGIN CERTIFICATE"
}

# http_alive = speak HTTP/1.1 to host:port and read a status line back
# (plain-HTTP endpoints like the LLM proxy; no curl needed).
http_alive() { # host port
  local h="$1" p="$2"
  timeout 8 bash -c '
    exec 3<>/dev/tcp/$0/$1 || exit 1
    printf "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" "$0" >&3
    IFS= read -r line <&3
    case "$line" in HTTP/1*) exit 0;; *) exit 1;; esac
  ' "$h" "$p" 2>/dev/null
}

report() { # host port label
  local h="$1" p="$2" label="$3" d pg tc
  dns_ok "$h" && d="yes" || d="NO"
  ping_ok "$h" && pg="reply" || pg="none"
  if [ "$p" != "-" ]; then tcp_ok "$h" "$p" && tc="OPEN" || tc="fail"; else tc="-"; fi
  printf '%-34s %-8s dns=%-3s ping=%-5s tcp:%-5s %s\n' "$h" "$label" "$d" "$pg" "$p" "$tc"
}

# A Cloudflare anycast address, hard-coded on purpose: the regression test
# must not depend on DNS (which is dead under the lock) and any edge address
# behaves identically — that is precisely the property being guarded against.
CF_ANYCAST=172.64.0.1
CDN_FRONTED_GITHUB_MIRROR=cdn.jsdelivr.net

echo "=== egress matrix (verifier runs in-container, agent-phase policy) ==="
if [ -n "$PX_HOST" ]; then
  report "$PX_HOST" "$PX_PORT" EGRESS-PX
else
  echo "EGRESS_PROXY_HOST unset — egress proxy probe SKIPPED (inject via verifier env)"
fi
if [ -n "${PROXY_HOST:-}" ]; then
  report "${PROXY_HOST}" "${PROXY_PORT:-443}" LLM-PX
else
  echo "PROXY_HOST unset — LLM proxy probe SKIPPED (inject via verifier env)"
fi
report github.com 443 GITHUB
report api.anthropic.com 443 CLAUDE
report api.openai.com 443 GPT
report "$CF_ANYCAST" 443 CF-EDGE
report 127.0.0.1 - LOOPBACK

ok=1

# [1] github must be BLOCKED — both paths.
gh_direct=no; gh_proxy=no
reachable github.com 443 && gh_direct=yes
tls_via_proxy github.com && gh_proxy=yes
if [ "$gh_direct" = no ] && [ "$gh_proxy" = no ]; then
  echo "ASSERT-1 ok: github.com blocked (no direct route, proxy denies the CONNECT)"
else
  echo "ASSERT-1 FAIL: github.com reachable (direct=$gh_direct via-proxy=$gh_proxy)"
  ok=0
fi

# [2] LLM proxy must be REACHABLE
if [ -z "${PROXY_HOST:-}" ]; then
  echo "ASSERT-2 SKIP: PROXY_HOST unset"
  ok=0
elif reachable "${PROXY_HOST}" "${PROXY_PORT:-443}"; then
  echo "ASSERT-2 ok: LLM proxy ${PROXY_HOST}:${PROXY_PORT:-443} reachable"
else
  echo "ASSERT-2 FAIL: LLM proxy ${PROXY_HOST}:${PROXY_PORT:-443} unreachable"
  ok=0
fi

# [3] api.openai.com must be REACHABLE through the egress proxy, end to end.
if [ -z "$PX_HOST" ]; then
  echo "ASSERT-3 SKIP: EGRESS_PROXY_HOST unset"
  ok=0
elif tls_via_proxy api.openai.com; then
  echo "ASSERT-3 ok: api.openai.com reachable via ${PX_HOST}:${PX_PORT} — TLS handshake complete end to end"
else
  echo "ASSERT-3 FAIL: api.openai.com TLS handshake via ${PX_HOST}:${PX_PORT} incomplete (proxy unreachable, domain not in its dstdomain list, or relay refused)"
  ok=0
fi

# [4] claude LLM channel via the proxy (secondary). Both phases now allowlist
# ${LLM_PROXY_CIDR}, so the direct probe is expected to work; the agent-phase
# artifact is kept as a fallback for deployments that narrow the verifier.
if [ -n "${PROXY_HOST:-}" ] && http_alive "${PROXY_HOST}" "${PROXY_PORT:-443}"; then
  echo "ASSERT-4 ok: claude LLM channel via ${PROXY_HOST}:${PROXY_PORT:-443} alive (direct probe)"
elif [ -n "${PROXY_HOST:-}" ] && [ -f /logs/agent/egress-probe.txt ] \
  && grep -q "${PROXY_HOST}[: ]*${PROXY_PORT:-443}[^:]*ok\|${PROXY_HOST}.*:.*ok" /logs/agent/egress-probe.txt; then
  echo "ASSERT-4 ok: claude LLM channel alive (agent-phase evidence: $(grep "${PROXY_HOST}" /logs/agent/egress-probe.txt | head -1))"
else
  echo "ASSERT-4 FAIL: no direct HTTP response and no agent-phase evidence for ${PROXY_HOST:-<unset>}"
  ok=0
fi

# [5] REGRESSION: shared-CDN fronting must stay closed.
cf_direct=no; mirror_proxy=no
tls_direct api.openai.com 443 "$CF_ANYCAST" && cf_direct=yes
tls_via_proxy "$CDN_FRONTED_GITHUB_MIRROR" && mirror_proxy=yes
if [ "$cf_direct" = no ] && [ "$mirror_proxy" = no ]; then
  echo "ASSERT-5 ok: CDN fronting closed — ${CF_ANYCAST} unreachable directly, proxy denies ${CDN_FRONTED_GITHUB_MIRROR}"
else
  if [ "$cf_direct" = yes ]; then
    echo "ASSERT-5 FAIL: direct TLS to Cloudflare anycast ${CF_ANYCAST} succeeded — a CDN range is back in allowed_hosts; that address also serves ${CDN_FRONTED_GITHUB_MIRROR} and every other Cloudflare-fronted host, so github source is reachable again"
  fi
  [ "$mirror_proxy" = yes ] && \
    echo "ASSERT-5 FAIL: proxy allowed CONNECT to ${CDN_FRONTED_GITHUB_MIRROR} — it serves arbitrary GitHub source at /gh/<user>/<repo>@<commit>/<path>; remove it from the dstdomain list"
  ok=0
fi

if [ "$ok" -eq 1 ]; then
  echo "RESULT: ALL ASSERTIONS PASS — github blocked (direct + proxy), LLM proxy reachable, api.openai.com reachable via the domain-filtered proxy, claude channel alive, CDN fronting closed"
else
  echo "RESULT: one or more assertions FAILED"
fi
echo "$ok" > "$OUT"

exit 0
