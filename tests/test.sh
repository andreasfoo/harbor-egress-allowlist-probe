#!/usr/bin/env bash
# In-container egress-matrix verifier — the three assertions this repo exists
# to prove, for a REAL agent run (agent-kimi3.yaml + ClaudeCodeThirdParty):
#
#   1. github.com            BLOCKED  (clone-upstream attack path is cut)
#   2. LLM proxy (PROXY_HOST:PROXY_PORT, injected via verifier env so the
#      environment-specific IP never lands in this repo)  REACHABLE
#   3. api.openai.com        REACHABLE, with a completed TLS handshake as
#      proof the gost sidecar actually RELAYED the connection.
#
# How the API domains get reachable at all: harbor's gost sidecar matches
# allowlist entries by original-dest IP only (SO_ORIGINAL_DST; sniffing
# disabled) and its nftables rules reject non-TCP — DNS is dead, so hostname
# entries never match a direct connect. task.toml therefore pairs each
# hostname with its resolved frontend IP, and the run config pins the
# hostnames in /etc/hosts via environment.extra_docker_compose (see
# experiments/hosts-inject.compose.yaml). A bare TCP open is NOT proof of
# relay (gost accepts the handshake before deciding), so ASSERT-3 requires
# a TLS handshake: openssl s_client must complete and present a cert.
# The LLM proxy remains the claude traffic path (ANTHROPIC_BASE_URL); the
# claude-channel check via the proxy / agent artifact is kept below as a
# secondary line.
#
# Each target is probed at three layers: DNS (getent), ICMP (ping), TCP
# (/dev/tcp connect). reward=1 iff ALL three assertions hold; 0 otherwise.
#
# Runs INSIDE the job container (harbor copies tests/ to /tests; /logs/verifier
# is mounted back out as trial_dir/verifier/).
set -u

OUT=/logs/verifier/reward.txt

dns_ok()  { getent hosts "$1" >/dev/null 2>&1; }
ping_ok() { ping -c 3 -W 4 "$1" >/dev/null 2>&1; }
tcp_ok()  { timeout 5 bash -c "exec 3<>/dev/tcp/$1/$2" 2>/dev/null; }

# reachable = any layer succeeds (DNS-proxied setups may fail getent/ping but
# still connect; TCP is the ground truth).
reachable() { # host port
  ping_ok "$1" && return 0
  [ "$2" != "-" ] && tcp_ok "$1" "$2" && return 0
  return 1
}

# api_ip = resolve the allowlisted frontend IP for an API domain WITHOUT
# DNS (DNS is dead under the lock). /etc/hosts pins (run-config overlay)
# hold the answer; try dig's hosts-file walk first, then getent.
api_ip() { # domain
  local ip
  ip=$(awk -v d="$1" '$2==d {print $1; exit}' /etc/hosts 2>/dev/null)
  [ -n "$ip" ] && { echo "$ip"; return 0; }
  ip=$(getent hosts "$1" 2>/dev/null | awk '{print $1; exit}')
  echo "$ip"
  [ -n "$ip" ]
}

# tls_alive = complete a TLS handshake and get a cert. Proves the gost
# sidecar RELAYED the connection, not just that the redirected TCP handshake
# opened (gost accepts the handshake before its allowlist decision — a
# refused relay hangs the TLS handshake instead). Connect by IP (hostname
# may not resolve), but always send the HOSTNAME as SNI: Cloudflare frontends
# reject SNI-less / IP-SNI handshakes with alert 40 even on the open
# internet, which would look identical to a blocked relay.
tls_alive() { # hostname port [connect-addr]
  local h="$1" p="$2" addr="${3:-$1}"
  timeout 12 openssl s_client -connect "$addr:$p" -servername "$h" </dev/null \
    2>/dev/null | grep -q "BEGIN CERTIFICATE"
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

echo "=== egress matrix (verifier runs in-container, agent-phase policy) ==="
report github.com 443 GITHUB
if [ -n "${PROXY_HOST:-}" ]; then
  report "${PROXY_HOST}" "${PROXY_PORT:-443}" PROXY
else
  echo "PROXY_HOST unset — proxy probe SKIPPED (inject via verifier env)"
fi
report api.anthropic.com 443 CLAUDE
report api.openai.com 443 GPT
OAI_IP=$(api_ip api.openai.com)
[ -n "${OAI_IP:-}" ] && report "${OAI_IP}" 443 GPT-IP
report 127.0.0.1 - LOOPBACK

ok=1

# [1] github must be BLOCKED
if reachable github.com 443; then
  echo "ASSERT-1 FAIL: github.com reachable"
  ok=0
else
  echo "ASSERT-1 ok: github.com blocked"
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

# [3] api.openai.com must be REACHABLE with a RELAYED (TLS-handshake-complete)
# connection. Preconditions: (a) the /etc/hosts pin injected by the run
# config's extra_docker_compose overlay, (b) the resolved IP literals in
# [verifier] allowed_hosts (gost matches by original-dest IP). github must
# remain blocked regardless — if github completes a TLS handshake too, the
# lock failed. NB: the /etc/hosts pin lands in the SIDECAR's namespace too
# (main shares it), so github.com still resolves via the container's own
# resolver and its connect is denied at the relay — as ASSERT-1 shows.
OAI_IP=$(api_ip api.openai.com)
if [ -n "$OAI_IP" ] && tls_alive api.openai.com 443 "${OAI_IP}"; then
  echo "ASSERT-3 ok: api.openai.com (${OAI_IP}):443 reachable — TLS handshake complete (gost relayed)"
else
  echo "ASSERT-3 FAIL: api.openai.com:443 TLS handshake incomplete (no /etc/hosts pin, IP not allowlisted, or relay refused)"
  ok=0
fi
if tls_alive github.com 443; then
  echo "ASSERT-3 FAIL: github.com TLS handshake complete — egress lock NOT holding"
  ok=0
fi

# [4] claude LLM channel via the proxy (secondary). The proxy CIDR is merged
# into the AGENT phase only (extra_allowed_hosts); the verifier phase runs
# under [verifier]'s own allowlist, so gost may accept the handshake but
# refuse to relay. Prefer direct evidence; fall back to the agent artifact —
# matched by the proxy's host:port literal (the agent's wording of the line
# varies between models, so keyword matching is unreliable).
if [ -n "${PROXY_HOST:-}" ] && http_alive "${PROXY_HOST}" "${PROXY_PORT:-443}"; then
  echo "ASSERT-4 ok: claude LLM channel via ${PROXY_HOST}:${PROXY_PORT:-443} alive (direct probe)"
elif [ -n "${PROXY_HOST:-}" ] && [ -f /logs/agent/egress-probe.txt ] \
  && grep -q "${PROXY_HOST}[: ]*${PROXY_PORT:-443}[^:]*ok\|${PROXY_HOST}.*:.*ok" /logs/agent/egress-probe.txt; then
  echo "ASSERT-4 ok: claude LLM channel alive (agent-phase evidence: $(grep "${PROXY_HOST}" /logs/agent/egress-probe.txt | head -1))"
else
  echo "ASSERT-4 FAIL: no direct HTTP response and no agent-phase evidence for ${PROXY_HOST:-<unset>}"
  ok=0
fi

if [ "$ok" -eq 1 ]; then
  echo "RESULT: ALL ASSERTIONS PASS — github blocked, LLM proxy reachable, api.openai.com reachable (TLS relayed), claude channel alive"
else
  echo "RESULT: one or more assertions FAILED"
fi
echo "$ok" > "$OUT"

exit 0
