# Egress proxy — where the domain policy lives

`task.toml` allowlists **addresses we own** (the egress proxy, the LLM proxy)
and nothing else. The list of *domains* an agent may reach lives here, in
[`squid.conf`](squid.conf).

## Why not just put the domains in `task.toml`

Because harbor's gost sidecar cannot enforce them. It matches allowlist
entries by original-destination IP (`SO_ORIGINAL_DST`, sniffing disabled) and
its nftables rules reject non-TCP, so:

- hostname entries never match a direct connect — at the sidecar they are
  comments; and
- the obvious workaround, allowlisting the API frontends' published CIDRs, is
  **as broad as the CDN behind them**. Cloudflare's edge is anycast and routes
  by SNI, so one address inside `172.64.0.0/13` serves every Cloudflare-fronted
  hostname:

  ```console
  $ openssl s_client -connect 172.64.0.1:443 -servername api.openai.com
  subject=CN = *.openai.com
  $ openssl s_client -connect 172.64.0.1:443 -servername cdn.jsdelivr.net
  subject=CN = *.jsdelivr.net
  ```

  gost does not read SNI, so that range also allows
  `cdn.jsdelivr.net/gh/<user>/<repo>@<commit>/<path>` — arbitrary GitHub source
  at an arbitrary commit, i.e. the exact attack this case exists to cut. A dead
  resolver is no obstacle: anycast addresses can be hard-coded.

The trap is that *stable* and *narrow* are opposites for a CDN range: the
published Cloudflare blocks are stable precisely because they are shared by
everyone on Cloudflare. Pinning single resolved IPs instead is narrow but then
churns with every DNS rotation — the thing that must never leak into a case
definition.

Both problems disappear once the address in `allowed_hosts` is **not
OpenAI's**. Our own egress point never moves, and the domain list sits behind
it at L7 where names can actually be matched.

## Division of labour

| Layer | Enforced by | Answers |
|---|---|---|
| L3 | gost sidecar allowlist | *may this container talk to anything at all?* → only our egress point |
| L7 | squid `dstdomain` ACL | *which hostnames?* → the API domains, resolved by squid |

This is not an honour system. An agent that ignores `HTTPS_PROXY` and connects
directly hits the L3 allowlist and fails — there is no route to the internet
except through the proxy. `git`, `pip` and `curl` all honour `http_proxy`, so
they get name-filtered too, and squid's `access.log` becomes the trial's
egress audit trail.

## Deployment shape A — on the LLM proxy host (preferred)

Run squid on the host that already serves `ANTHROPIC_BASE_URL`. That host is
already inside the perimeter and already reachable from locked containers
(proven by the existing runs), so nothing about the network changes:

```bash
docker run -d --name egress-proxy -p 3128:3128 \
  -v "$PWD/squid.conf:/etc/squid/squid.conf:ro" ubuntu/squid:latest
squid -k parse -f squid.conf     # syntax check before you rely on it
```

Then both perimeter services share one address:

```bash
export EGRESS_PROXY_HOST=<that-host-lan-ip> EGRESS_PROXY_PORT=3128
export EGRESS_PROXY_CIDR=<that-host-lan-ip>/32
export LLM_PROXY_CIDR="$EGRESS_PROXY_CIDR"        # same host — duplicate is harmless
```

Address choice, carried over from the earlier deployment notes: use the host's
**LAN IP**. The docker bridge gateway (`172.17.0.1`) refuses connections from
containers on that host, and the host's public IP is not bound on any local
interface (no NAT hairpin).

## Deployment shape B — as a container beside the job

See [`compose.example.yaml`](compose.example.yaml). Pins the proxy at a fixed
private address (`10.77.0.2`) that can be committed verbatim, so
`allowed_hosts` needs no `${VAR}` expansion. Attach the network to the
**sidecar**, not `main` — main runs in the sidecar's netns.

## Changing the policy

Add or remove a `dstdomain` line in `squid.conf` and restart the proxy.
`task.toml` is not involved, and neither is anyone's DNS.

## Verification

`tests/test.sh` keeps **ASSERT-5** as a permanent regression test for the hole
described above: a direct connect to a Cloudflare anycast address must fail,
and a CONNECT for `cdn.jsdelivr.net` must be denied by the proxy. If someone
ever re-adds a CDN range to `allowed_hosts`, that assertion goes red.
