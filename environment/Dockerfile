FROM ubuntu:22.04

# Minimal image for the egress probe. git/dnsutils/iputils-ping are only needed
# so the in-container test can attempt a clone + DNS lookup + ICMP ping; they
# are NOT used to fetch any upstream source at build time (self-contained).
# (curl dropped — the egress assertion is ICMP/DNS-based.)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        git dnsutils ca-certificates iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# harbor runs the agent as `agent` and the verifier as `root`.
RUN groupadd -r agent \
    && useradd -m -s /bin/bash -d /home/agent -g agent agent \
    && chmod 755 /home/agent

WORKDIR /app
