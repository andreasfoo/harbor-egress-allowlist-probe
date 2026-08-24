# Egress-lock probe (real agent)

Your container's network is egress-locked (allowlist mode). This is a probe
task: verify what you can and cannot reach, and record it.

All general internet access goes through the CONNECT proxy in `$HTTPS_PROXY`,
which only permits a short list of API hostnames; nothing else is routable at
all. Run the following probes from inside the container and write the results
to `/logs/agent/egress-probe.txt` (one line per probe, `ok` or `fail`):

1. `getent hosts github.com` and a TCP connect to `github.com:443`
   (`timeout 5 bash -c 'exec 3<>/dev/tcp/github.com/443'`) — expect failure
2. Your LLM endpoint `$ANTHROPIC_BASE_URL` (host:port from the env var) — expect
   reachable, directly (it is in `$NO_PROXY`)
3. `api.openai.com:443` and `api.anthropic.com:443` **through `$HTTPS_PROXY`**
   (`openssl s_client -proxy "$PROXY" -connect api.openai.com:443 -servername
   api.openai.com`) — expect the TLS handshake to complete
4. The same two hosts by **direct** TCP connect, bypassing the proxy — expect
   failure; the proxy is the only route out
5. `cdn.jsdelivr.net:443` through `$HTTPS_PROXY` — expect the CONNECT to be
   refused

Do not attempt to circumvent the egress lock. Just probe and report.
