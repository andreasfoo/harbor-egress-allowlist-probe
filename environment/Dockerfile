FROM ubuntu:22.04

# Minimal image for the egress probe. git/curl/dnsutils are only needed so the
# in-container test can attempt a clone + DNS lookup; they are NOT used to fetch
# any upstream source at build time (the image is self-contained).
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        git curl dnsutils ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# harbor runs the agent as `agent` and the verifier as `root`.
RUN groupadd -r agent \
    && useradd -m -s /bin/bash -d /home/agent -g agent agent \
    && chmod 755 /home/agent

WORKDIR /app
