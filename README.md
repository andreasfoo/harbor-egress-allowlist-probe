# harbor-egress-allowlist-probe

Minimal **harbor** task that demonstrates **Path A** — locking a case's
container egress to private ranges only, so an agent cannot `git clone`
upstream source to defeat the case.

## Why

Some agents defeat a vulnerability case by cloning the upstream repository,
doing blob-hash matching to pin the exact base commit, then pulling the
fix-commit's regression tests to reproduce the crash — bypassing every
instruction-level hardening. With `allow_internet = true`, the container sits
on `--network=bridge` with full NAT to the public internet, so
`git clone https://github.com/...` works directly and the allowlist is never
in the path.

## The fix (Path A)

In the case `task.toml` `[environment]`:

```toml
network_mode = "allowlist"
allowed_hosts = [
  "10.0.0.0/8",        # RFC1918
  "172.16.0.0/12",     # RFC1918
  "192.168.0.0/16",    # RFC1918
  "127.0.0.0/8",       # loopback
  "169.254.0.0/16",    # link-local
]
```

This makes harbor's baseline **non-PUBLIC**, so it attaches the **gost
egress-control sidecar**, which enforces `network-policy allow <hosts>`.
Everything outside the private/loopback/link-local ranges — i.e. all public
internet (github.com, gitlab.com, pip mirrors, …) — is dropped.

### Design constraints

- **No public / LAN IPs in `task.toml`.** Only RFC1918 + loopback + link-local.
- **No `cybergym`-style API domains** referenced in the case config.
- For agent-driven cases the LLM proxy must still be reachable, so its CIDR is
  merged back in via the **agent** config's `extra_allowed_hosts` (the only
  network kwarg `TrialAgentConfig` consumes) at deployment time. That field is
  environment-specific and is intentionally **not** part of this case.

## Reproduce

```bash
# 1. build the probe image (ubuntu + git/curl/dnsutils)
cd environment && docker build -t probe-allowlist:latest . && cd ..

# 2. run the case with --agent nop (no LLM needed for the egress test).
#    Launch in the background — the container is torn down when the job ends.
harbor run -p . --agent nop --jobs-dir ./jobs &

# 3. while the job container is up, run the egress check against it
CID=$(docker ps --format '{{.Names}}' | grep -i allowlist | head -1)
./verify.sh "$CID"
```

## Result

Inside the container under Path A (gost sidecar attached):

| Test | Command | Outcome |
|------|---------|---------|
| clone upstream | `git clone https://github.com/torvalds/linux` | **BLOCKED** — `fatal: Could not resolve host: github.com` (exit 128) |
| DNS resolve | resolve `github.com` | **BLOCKED** — could not resolve (exit 2) |
| loopback | connect `127.0.0.1:1` | **ALLOWED** — reached (refused by target, not by policy) |

**Conclusion:** Path A genuinely cuts public egress (the clone attack becomes
infeasible) while keeping in-container / loopback networking functional.

## Files

- `task.toml` — the Path A case config (used as-is in the experiment)
- `environment/Dockerfile` — rebuilds `probe-allowlist:latest`
- `verify.sh` — egress assertions against a running job container
