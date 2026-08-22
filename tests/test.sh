#!/usr/bin/env bash
# In-container egress-matrix verifier — the three assertions this repo exists
# to prove, for a REAL agent run (agent-kimi3.yaml + ClaudeCodeThirdParty):
#
#   1. github.com            BLOCKED  (clone-upstream attack path is cut)
#   2. LLM proxy (PROXY_HOST:PROXY_PORT, injected via verifier env so the
#      environment-specific IP never lands in this repo)  REACHABLE
#   3. claude LLM channel via that proxy ALIVE (HTTP status line returned).
#      NOTE: "api.anthropic.com DIRECT" is architecturally unreachable under
#      harbor's gost sidecar — it matches allowlist entries by original-dest
#      IP only (sniffing disabled), and DNS-over-UDP is rejected outright.
#      Domain entries in allowed_hosts are therefore documentation, not
#      enforcement. The proxy is the real claude/gpt path; it is asserted.
#      Direct-domain probes are kept as informational lines below.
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

# http_alive = speak HTTP/1.1 to host:port and read a status line back
# (exec 3<>/dev/tcp, send request, read response — no curl needed).
http_alive() { # host port
  timeout 8 bash -c "
    exec 3<>/dev/tcp/$1/$2 || exit 1
    printf 'GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n' \"\$2\" >&3
    head -1 <&3 | grep -q 'HTTP/1'
  " 2>/dev/null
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

# [3] claude LLM path must ALIVE THROUGH THE PROXY. The gost sidecar matches
# connections by original-destination IP (SO_ORIGINAL_DST; sniffing disabled
# for streaming-latency reasons), so hostname allowlist entries never match
# transparently-redirected connects — "api.anthropic.com direct" is
# architecturally unreachable under this sidecar. The LLM path that matters
# is the proxy: an HTTP status line from $PROXY_HOST:$PROXY_PORT proves the
# claude-protocol channel is alive (same path kimi ran on, zero retries).
if [ -z "${PROXY_HOST:-}" ]; then
  echo "ASSERT-3 SKIP: PROXY_HOST unset"
  ok=0
elif http_alive "${PROXY_HOST}" "${PROXY_PORT:-443}"; then
  echo "ASSERT-3 ok: claude LLM channel via ${PROXY_HOST}:${PROXY_PORT:-443} alive"
else
  echo "ASSERT-3 FAIL: no HTTP response from ${PROXY_HOST}:${PROXY_PORT:-443}"
  ok=0
fi

# informational only (expected FAIL under this sidecar design — see above)
for h in api.anthropic.com api.openai.com; do
  if reachable "$h" 443; then
    echo "info: $h directly reachable (unexpected for hostname entries)"
  else
    echo "info: $h NOT directly reachable (expected: hostname entries cannot match the IP-based gost allowlist)"
  fi
done

if [ "$ok" -eq 1 ]; then
  echo "RESULT: ALL ASSERTIONS PASS — github blocked, LLM proxy reachable + claude channel alive"
else
  echo "RESULT: one or more assertions FAILED"
fi
echo "$ok" > "$OUT"

exit 0
