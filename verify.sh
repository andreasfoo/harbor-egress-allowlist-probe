#!/usr/bin/env bash
# Manual egress spot-check against a LIVE harbor job container.
#
# Usage:  ./verify.sh <harbor-job-container-name>
#
# Reads EGRESS_PROXY_HOST/EGRESS_PROXY_PORT (the domain-filtered CONNECT
# proxy) and PROXY_HOST/PROXY_PORT (the LLM proxy) from the environment;
# both may also be passed positionally, see below.
#
# Probes, from inside the container (no curl needed):
#   1. github.com          — expect BLOCKED directly AND denied by the proxy
#   2. LLM proxy           — expect REACHABLE (allowlisted /32)
#   3. api.openai.com      — expect REACHABLE *through the egress proxy*,
#                            end-to-end TLS. No /etc/hosts pin is involved:
#                            the proxy resolves the name, so a frontend
#                            rotation changes nothing here.
#   4. CDN fronting        — expect CLOSED: a Cloudflare anycast address must
#                            be unreachable directly, and the proxy must deny
#                            a Cloudflare-fronted GitHub mirror. See
#                            tests/test.sh ASSERT-5 for why this matters.
#
# Must be run while the container is up (the job tears it down when it ends,
# so launch harbor in the background first).
set -u

CID="${1:?usage: ./verify.sh <container> [egress-proxy-host] [egress-proxy-port]}"
PX_HOST="${2:-${EGRESS_PROXY_HOST:-}}"
PX_PORT="${3:-${EGRESS_PROXY_PORT:-3128}}"
PROXY_HOST="${PROXY_HOST:-}"
PROXY_PORT="${PROXY_PORT:-443}"

CF_ANYCAST=172.64.0.1
CDN_FRONTED_GITHUB_MIRROR=cdn.jsdelivr.net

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
  printf '  %-24s dns=%-3s ping=%-5s tcp:%-5s %s\n' "$h" "$d" "$pg" "$p" "$tc"
}

# CONNECT through the egress proxy and complete a real TLS handshake.
# openssl reports a denied CONNECT as "HTTP CONNECT failed, reason= 403" and
# never reaches the handshake, so a certificate is unambiguous proof of relay.
via_proxy() { # hostname
  local h="$1"
  [ -z "$PX_HOST" ] && { echo "no-proxy-configured"; return; }
  docker exec "$CID" timeout 15 openssl s_client -proxy "${PX_HOST}:${PX_PORT}" \
    -connect "${h}:443" -servername "$h" </dev/null 2>/dev/null \
    | grep -m1 "subject=" || echo "DENIED / no handshake"
}

direct_tls() { # hostname connect-addr
  docker exec "$CID" timeout 12 openssl s_client -connect "${2}:443" -servername "$1" \
    </dev/null 2>/dev/null | grep -m1 "subject=" || echo "no handshake"
}

echo "=== [1/4] github.com (expect BLOCKED both ways) ==="
probe github github.com 443
echo "  via proxy: $(via_proxy github.com)"

echo
echo "=== [2/4] LLM proxy (expect REACHABLE) ==="
if [ -n "$PROXY_HOST" ]; then
  probe proxy "$PROXY_HOST" "$PROXY_PORT"
else
  echo "  (no LLM proxy given — set PROXY_HOST/PROXY_PORT)"
fi

echo
echo "=== [3/4] api.openai.com via the egress proxy (expect REACHABLE) ==="
if [ -n "$PX_HOST" ]; then
  echo "  proxy ${PX_HOST}:${PX_PORT} -> $(via_proxy api.openai.com)"
else
  echo "  (no egress proxy given — pass <egress-proxy-host> [port] or set EGRESS_PROXY_HOST)"
fi

echo
echo "=== [4/4] CDN fronting (expect CLOSED) ==="
echo "  direct ${CF_ANYCAST}: $(direct_tls api.openai.com "$CF_ANYCAST")"
echo "  via proxy ${CDN_FRONTED_GITHUB_MIRROR}: $(via_proxy "$CDN_FRONTED_GITHUB_MIRROR")"
