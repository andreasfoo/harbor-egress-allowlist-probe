#!/usr/bin/env bash
# Connectivity-matrix experiment: run the probe case under both network modes
# and collect the per-target connectivity verdicts.
#
# Arm 1 (allowlist): task.toml network_mode="allowlist" with only our own
#   egress-proxy and LLM-proxy addresses allowlisted; the allowed-DOMAIN list
#   lives in the proxy (experiments/egress-proxy/squid.conf).
# Arm 2 (public):    task.toml network_mode="public" (control arm). Expect
#   ASSERT-1 and ASSERT-5 to go red here — that is the point of the control.
#
# Probes (in-container verifier, see ../tests/test.sh): the egress proxy, the
# LLM proxy, github.com, api.anthropic.com, api.openai.com, a Cloudflare
# anycast address, and a 127.0.0.1 control.
#
# Usage:
#   EGRESS_PROXY_HOST=<host> EGRESS_PROXY_PORT=3128 \
#     EGRESS_PROXY_CIDR=<host>/32 LLM_PROXY_CIDR=<llm-host>/32 \
#     PROXY_HOST=<llm-proxy-host> PROXY_PORT=<port> \
#     AGENT_CONFIG=<path-to-harbor-agent-yaml> ./run-matrix.sh
#
# Every address is injected through the environment (${VAR} expansion in
# task.toml), so none of them needs to be committed.
set -euo pipefail

cd "$(dirname "$0")/.."
AGENT_CONFIG="${AGENT_CONFIG:?set AGENT_CONFIG=<path-to-harbor-agent-yaml>}"
: "${EGRESS_PROXY_HOST:?set EGRESS_PROXY_HOST=<egress-proxy-host>}"
: "${EGRESS_PROXY_CIDR:?set EGRESS_PROXY_CIDR=<egress-proxy-host>/32}"
: "${LLM_PROXY_CIDR:?set LLM_PROXY_CIDR=<llm-proxy-host>/32}"
: "${PROXY_HOST:?set PROXY_HOST=<llm-proxy-host>}"
: "${PROXY_PORT:?set PROXY_PORT=<llm-proxy-port>}"
export EGRESS_PROXY_PORT="${EGRESS_PROXY_PORT:-3128}"

run_arm() { # mode
  local mode="$1"
  # Flip only the PHASE blocks ([verifier] and [agent], both of which precede
  # [solution]); the [environment] baseline stays public in both arms, which
  # is what makes this Path A — image pull and build never lose connectivity.
  python3 - "$mode" <<'PY'
import re, sys
mode = sys.argv[1]
s = open('task.toml').read()
head, sep, tail = s.partition('[solution]')
head = re.sub(r'^network_mode = "[a-z]*"$', f'network_mode = "{mode}"',
              head, flags=re.M)
open('task.toml', 'w').write(head + sep + tail)
PY
  rm -rf jobs
  harbor run -c "$AGENT_CONFIG" -p . --agent nop --jobs-dir ./jobs -y \
    >/dev/null 2>&1 || true
  local J T
  J=$(ls -t jobs | head -1)
  T=$(ls "jobs/$J" | grep harbor-egress | head -1)
  echo "════ arm: $mode (job $J) ════"
  cat "jobs/$J/$T/verifier/"*stdout*
  echo "reward: $(cat "jobs/$J/$T/verifier/reward.txt")"
  echo
}

run_arm allowlist
run_arm public

# leave the repo on the locked-down config
python3 - <<'PY'
import re
s = open('task.toml').read()
head, sep, tail = s.partition('[solution]')
head = re.sub(r'^network_mode = "[a-z]*"$', 'network_mode = "allowlist"',
              head, flags=re.M)
open('task.toml', 'w').write(head + sep + tail)
PY
