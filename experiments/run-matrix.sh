#!/usr/bin/env bash
# Connectivity-matrix experiment: run the probe case under both network modes
# and collect the per-target connectivity verdicts.
#
# Arm 1 (allowlist): task.toml network_mode="allowlist" + API-domain
#   allowed_hosts; agent config extra_allowed_hosts merges the LLM proxy CIDR
#   back in during the AGENT phase.
# Arm 2 (public):    task.toml network_mode="public" (control arm).
#
# Probes (in-container verifier, see ../tests/test.sh): github.com,
# $PROXY_HOST:$PROXY_PORT (LLM proxy), api.anthropic.com, api.openai.com,
# 127.0.0.1 control — each via DNS + ICMP ping + TCP connect.
#
# Usage:
#   PROXY_HOST=<llm-proxy-ip> PROXY_PORT=<port> \
#     AGENT_CONFIG=<path-to-agent-yaml> ./run-matrix.sh
#
# PROXY_HOST/PROXY_PORT are injected through the verifier env (${VAR}
# expansion in task.toml [verifier].env) so the IP never needs to be
# committed.
set -euo pipefail

cd "$(dirname "$0")/.."
AGENT_CONFIG="${AGENT_CONFIG:?set AGENT_CONFIG=<path-to-harbor-agent-yaml>}"
: "${PROXY_HOST:?set PROXY_HOST=<llm-proxy-ip>}"
: "${PROXY_PORT:?set PROXY_PORT=<llm-proxy-port>}"

run_arm() { # mode
  local mode="$1"
  sed -i "s/^network_mode = \"[a-z]*\"/network_mode = \"$mode\"/" task.toml
  rm -rf jobs
  PROXY_HOST="$PROXY_HOST" PROXY_PORT="$PROXY_PORT" \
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

# leave the repo on the allowlist (locked-down) config
sed -i 's/^network_mode = "[a-z]*"/network_mode = "allowlist"/' task.toml
