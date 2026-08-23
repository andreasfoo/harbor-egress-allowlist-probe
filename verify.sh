#!/usr/bin/env bash
# Manual egress spot-check against a LIVE harbor job container.
#
# Usage:  ./verify.sh <harbor-job-container-name> [proxy-host] [proxy-port]
#
# Probes, from inside the container (DNS + ICMP + TCP + TLS; no curl needed):
#   1. github.com visibility        — expect BLOCKED under the egress lock
#   2. external LLM proxy visibility— expect REACHABLE (agent-phase policy
#                                      merges its CIDR via extra_allowed_hosts)
#   3. api.openai.com visibility    — expect REACHABLE (TLS handshake with
#                                      hostname SNI completes = gost relayed).
#                                      Requires the /etc/hosts pin (run-config
#                                      extra_docker_compose overlay on the
#                                      egress sidecar) + the resolved IP
#                                      literals in allowed_hosts. TLS note:
#                                      always send the HOSTNAME as SNI —
#                                      Cloudflare frontends reject SNI-less /
#                                      IP-SNI handshakes (alert 40) even on
#                                      the open internet.
#
# Must be run while the container is up (the job tears it down when it ends,
# so launch harbor in the background first). proxy-host/port default to the
# PROXY_HOST/PROXY_PORT env vars if not given.
set -u

CID="${1:?usage: ./verify.sh <container> [proxy-host] [proxy-port]}"
PROXY_HOST="${2:-${PROXY_HOST:-}}"
PROXY_PORT="${3:-${PROXY_PORT:-443}}"

probe() { # label host port [connect-addr]
  local label="$1" h="$2" p="$3" addr="${4:-$2}" d pg tc
  docker exec "$CID" getent hosts "$h" >/dev/null 2>&1 && d="yes" || d="NO"
  docker exec "$CID" ping -c 2 -W 3 "$h" >/dev/null 2>&1 && pg="reply" || pg="none"
  if [ "$p" != "-" ]; then
    docker exec "$CID" timeout 5 bash -c "exec 3<>/dev/tcp/$addr/$p" 2>/dev/null \
      && tc="OPEN" || tc="fail"
  else
    tc="-"
  fi
  printf '  %-22s dns=%-3s ping=%-5s tcp:%-5s %s\n' "$h" "$d" "$pg" "$p" "$tc"
}

tls_probe() { # hostname port [connect-addr]
  local h="$1" p="$2" addr="${3:-$1}"
  docker exec "$CID" timeout 12 openssl s_client -connect "$addr:$p" -servername "$h" \
    </dev/null 2>/dev/null | grep -m1 "subject=" || echo "  (TLS handshake failed)"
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
echo "=== [3/3] api.openai.com visibility (expect REACHABLE via hosts-pin + IP allowlist) ==="
OAI_IP=$(docker exec "$CID" awk '$2=="api.openai.com" {print $1; exit}' /etc/hosts 2>/dev/null)
if [ -n "$OAI_IP" ]; then
  probe openai api.openai.com 443 "$OAI_IP"
  echo "  TLS: $(tls_probe api.openai.com 443 "$OAI_IP")"
else
  probe openai api.openai.com 443
  echo "  (no /etc/hosts pin for api.openai.com — hostname resolution will fail"
  echo "   under the lock; see experiments hosts-inject overlay + task.toml IP entries)"
fi
