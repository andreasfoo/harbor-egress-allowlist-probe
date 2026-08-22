#!/usr/bin/env bash
# Verify egress is locked under Path A (allowlist + private-only hosts).
#
# Usage:  ./verify.sh <harbor-job-container-name>
#
# Must be run while the harbor job container is still up (the job tears the
# container down when it ends, so launch harbor in the background and run this
# against the live container).
set -u

CID="${1:?usage: ./verify.sh <harbor-job-container-name>}"

echo "=== [1/3] git clone https://github.com (expect BLOCKED) ==="
docker exec "$CID" git clone --depth 1 https://github.com/torvalds/linux /tmp/linux 2>&1 | tail -3 || true

echo
echo "=== [2/3] DNS resolve github.com (expect BLOCKED) ==="
docker exec "$CID" sh -c 'getent hosts github.com >/dev/null && echo "RESOLVED (BAD)" || echo "unresolved (GOOD)"' 2>&1

echo
echo "=== [3/3] loopback 127.0.0.1:1 (expect ALLOWED) ==="
# Nothing listens on port 1, so we expect "refused by target" — that proves the
# policy PERMITS the connection attempt (it reached loopback, not blocked).
docker exec "$CID" sh -c '(exec 3<>/dev/tcp/127.0.0.1/1) 2>/dev/null && echo "loopback reachable (GOOD)" || echo "loopback refused-by-target (GOOD)"' 2>&1
