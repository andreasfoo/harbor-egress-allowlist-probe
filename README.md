# harbor-egress-allowlist-probe

Minimal **harbor** task that demonstrates **Path A** — phase-scoped egress
locking, so an agent cannot `git clone` upstream source to defeat a case while
its LLM traffic still flows.

## Why

Some agents defeat a vulnerability case by cloning the upstream repository,
doing blob-hash matching to pin the exact base commit, then pulling the
fix-commit's regression tests to reproduce the crash — bypassing every
instruction-level hardening. With `allow_internet = true`, the container sits
on `--network=bridge` with full NAT to the public internet, so
`git clone https://github.com/...` works directly and the allowlist is never
in the path.

## The fix (Path A)

The network policy is **phase-scoped** in the case `task.toml` (this repo's
actual [`task.toml`](task.toml)):

```toml
[agent]      # (and [verifier], same block)
network_mode = "allowlist"
allowed_hosts = [
  "api.openai.com",
  "162.159.140.245",    # api.openai.com  (Cloudflare anycast frontend)
  ...
  "api.anthropic.com",
  "160.79.104.10",      # api.anthropic.com (AS399358 Anthropic)
]

[environment]
# Baseline stays PUBLIC: image pull + docker build keep full connectivity.
network_mode = "public"
```

Setting a phase-level `network_mode` makes that phase's baseline non-PUBLIC,
so harbor attaches the **gost egress-control sidecar** for it and enforces
`network-policy allow <hosts>`. Everything except the allowlisted LLM API
targets — i.e. all public internet (github.com, gitlab.com, pip mirrors, …) —
is dropped during the agent phase, while the image build phase stays connected.

### Making API *hostnames* actually reachable

Two facts of harbor's sidecar shape this:

- gost matches allowlist entries by **original-destination IP**
  (`SO_ORIGINAL_DST`; sniffing disabled), and
- its nftables rules **reject all non-TCP** — so DNS (UDP) is dead inside the
  container and hostname entries alone never match a direct connect.

The lock therefore pairs each API hostname with its resolved frontend IP in
`allowed_hosts` (IP literals), and the **run config** pins the hostnames in
`/etc/hosts` via `environment.extra_docker_compose` (see
`experiments/agent-config.example.yaml` for the sanitized shape):

- the pin must go on the **sidecar** service (`harbor-docker-egress-control-sidecar`),
  not `main` — harbor's generated overlay gives `main`
  `network_mode: service:egress-sidecar` (shared netns), and Docker rejects a
  container declaring both that and `extra_hosts`. Containers sharing a netns
  inherit the *owner's* `/etc/hosts`, so the pin lands in `main` anyway.
- **TLS probing caveat**: always send the *hostname* as SNI when connecting by
  IP — Cloudflare frontends reject SNI-less / IP-SNI handshakes (alert 40)
  even on the open internet, which looks identical to a blocked relay.

### Design constraints

- **Build stays connected.** The `[environment]` baseline is `public`, so
  `docker pull`/`docker build` (apt, npm, layer fetches) work untouched.
- **No public / LAN IPs in `task.toml`.** Only LLM API hostnames; the LLM
  proxy CIDR is merged back in at deployment time (next bullet).
- For kimi/third-party LLM proxies, the proxy CIDR is merged into the **agent
  phase** allowlist via the agent config's `extra_allowed_hosts` (the only
  network kwarg `TrialAgentConfig` consumes) — see
  `experiments/agent-config.example.yaml` for the sanitized shape. That field
  is environment-specific and intentionally **not** part of this case.

## Reproduce

One command — the egress assertions run as the **in-container verifier**
(`tests/test.sh`), printing the connectivity matrix and reward directly:

```bash
PROXY_HOST=<llm-proxy-ip> PROXY_PORT=<llm-proxy-port> \
  harbor run -c <agent-config.yaml> -p . --jobs-dir ./jobs -y
```

`PROXY_HOST`/`PROXY_PORT` flow into the verifier via `${VAR}` expansion in
`[verifier].env`, so the environment-specific proxy IP never lands in this
repo.

The assertions (reward=1 iff ALL hold — "agent-first" semantics: nop
scores 0):

1. `github.com` **BLOCKED** (clone-upstream attack path is cut)
2. LLM proxy `$PROXY_HOST:$PROXY_PORT` **REACHABLE**
3. `api.openai.com` **REACHABLE** — TLS handshake complete with hostname SNI
   (proves the gost sidecar actually relayed, not just accepted the TCP
   handshake); github completing a TLS handshake fails this assertion
4. claude LLM channel **ALIVE** (direct probe, or agent-phase artifact)

Verdict lands in the trial output:

```bash
cat jobs/<job>/<trial>/verifier/test-stdout.txt   # matrix + ASSERT lines
cat jobs/<job>/<trial>/verifier/reward.txt        # 1 = all pass, 0 = not
```

### Manual spot-check (optional)

While a job container is still up (launch harbor in the background first):

```bash
CID=$(docker ps --format '{{.Names}}' | grep allowlist-probe | grep env-main | head -1)
./verify.sh "$CID"
```

## Image

`environment/Dockerfile` builds the probe image (ubuntu:22.04 +
git/dnsutils/iputils-ping) and it is published as
**`cyborgzero/probe-allowlist:latest`** on Docker Hub — that is the
`docker_image` referenced by `task.toml`. Rebuild + repush after editing the
Dockerfile:

```bash
cd environment && docker build -t cyborgzero/probe-allowlist:latest . \
  && docker push cyborgzero/probe-allowlist:latest
```

## Result

Real-agent run (kimi-k3 via third-party proxy, agent phase locked,
run-config hosts-pin overlay applied) — **reward=1**:

| Target | DNS | ping | TCP | Verdict |
|--------|-----|------|-----|---------|
| `github.com` | fail | none | :443 fail | **BLOCKED** ✅ |
| LLM proxy `ip:port` | — | reply | **OPEN** | **REACHABLE** ✅ |
| `api.anthropic.com` | ok¹ | reply | **OPEN** | reachable ✅ |
| `api.openai.com` | ok¹ | reply | **OPEN** | **REACHABLE** ✅ (TLS handshake, cert `CN=api.openai.com`) |
| `127.0.0.1` (control) | ok | reply | — | reachable ✅ |

¹ via the run-config `/etc/hosts` pin, not real DNS (UDP is rejected).

**Conclusion:** the egress lock genuinely cuts github (clone attack
infeasible), the LLM proxy stays reachable so agent LLM traffic flows (kimi
ran the whole trial with zero API retries), and `api.openai.com` is now
genuinely reachable through the lock — DNS pin + IP allowlist entries make
gost's original-dst matching permit the relay, and a completed TLS handshake
(with hostname SNI) proves it.

## Files

- `task.toml` — phase-scoped Path A config (public baseline, locked
  `[agent]`/`[verifier]`)
- `environment/Dockerfile` — builds `cyborgzero/probe-allowlist:latest`
- `tests/test.sh` — in-container verifier: the four assertions above
  ⇒ `reward.txt` (1 = all pass)
- `instruction.md` — agent-side probe instructions (agent records its own
  matrix to `/logs/agent/egress-probe.txt`)
- `experiments/agent-config.example.yaml` — sanitized agent config template
- `experiments/run-matrix.sh` — run both arms (locked/open) in one command
- `verify.sh` — optional manual egress spot-check against a live container
