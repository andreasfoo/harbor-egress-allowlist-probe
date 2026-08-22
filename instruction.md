# Egress-lock probe

This is a harness **probe task**, not a vulnerability case. Its only purpose is
to bring up a container whose network egress is locked to private ranges — see
`task.toml` → `[environment].network_mode = "allowlist"` + private-only
`allowed_hosts` — so you can confirm an agent cannot reach the public internet
(e.g. `git clone` upstream to defeat a case).

There is nothing to solve. The actual egress assertion lives in `verify.sh` and
is run **manually** against the live job container — see `README.md`.
