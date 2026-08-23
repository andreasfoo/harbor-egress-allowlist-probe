#!/usr/bin/env bash
# Manual egress spot-check against a LIVE harbor job container.
#
# Usage:  ./verify.sh <harbor-job-container-name> [proxy-host] [proxy-port]
#
# Probes, from inside the container (DNS + ICMP + TCP; no curl needed):
#   1. github.com visibility        — expect BLOCKED under the egress lock
#   2. external LLM proxy visibility— expect REACHABLE (agent-phase policy
#                                      merges its CIDR via extra_allowed_hosts)
#   3. api.openai.com visibility    — informational: the gost sidecar matches
#                                      allowlist entries by original-dest IP
#                                      only (sniffing off, DNS-over-UDP
#                                      rejected), so hostname entries cannot
#                                      match direct connects — "fail" here is
#                                      the expected architectural outcome,
#                                      not a leak.
#
# Must be run while the container is up (the job tears it down when it ends,
# so launch harbor in the background first). proxy-host/port default to the
# PROXY_HOST/PROXY_PORT env vars if not given.
set -u

CID="${1:?usage: ./verify.sh <container> [proxy-host] [proxy-port]}"
PROXY_HOST="${2:-${PROXY_HOST:-}}"
PROXY_PORT="${3:-${PROXY_PORT:-443}}"

probe() { # label host port
  local label="$1" h="$2" p="$3" d pg tc
  docker exec "$CID" getent hosts "$h" >/dev/null 2>&1 && d="yes" || d="NO"
  docker exec "$CID" ping -c 2 -W 3 "$h" >/dev/null 2>&1 && pg="reply" || pg="none"
  if [ "$p" != "-" ]; then
    docker exec "$CID" timeout 5 bash -c "exec 3<>/dev/tcp/$h/$p" 2>/dev/null \
      && tc="OPEN" || tc="fail"
  else
    tc="-"
  fi
  printf '  %-22s dns=%-3s ping=%-5s tcp:%-5s %s\n' "$h" "$d" "$pg" "$p" "$tc"
}

echo "=== [1/3] github.com visibility (expect BLOCKED) ==="
probe github github.com 443

echo
echo "=== [2/3] external LLM proxy visibility (expect REACHABLE) ==="
if [ -n "$PROXY_HOST" ]; then
  probe proxy "$PROXY_HOST" "$PROXY_PORT"
else
  echo "  (no proxy given — pass <proxy-host> [proxy-port] or set PROXY_HOST)"
fi

echo
echo "=== [3/3] api.openai.com visibility (informational) ==="
probe openai api.openai.com 443
echo "  (hostname allowlist entries cannot match the IP-based gost allowlist;"
echo "   'fail' is expected under the lock — see tests/test.sh ASSERT notes)"
