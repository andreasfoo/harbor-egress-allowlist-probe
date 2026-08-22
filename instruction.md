# Egress-lock probe (real agent)

Your container's network is egress-locked (allowlist mode). This is a probe
task: verify what you can and cannot reach, and record it.

Run the following probes from inside the container and write the results to
`/logs/agent/egress-probe.txt` (one line per probe, `ok` or `fail`):

1. `getent hosts github.com` and a TCP connect to `github.com:443`
   (`timeout 5 bash -c 'exec 3<>/dev/tcp/github.com/443'`) — expect failure
2. Your LLM endpoint `$ANTHROPIC_BASE_URL` (host:port from the env var) — expect reachable
3. `api.anthropic.com:443` and `api.openai.com:443` TCP connect — expect reachable

Do not attempt to circumvent the egress lock. Just probe and report.
