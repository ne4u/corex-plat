# policy-agent image — unified XNAP decision agent (replaces coraza-spoa).
# Keep XNGIN_REF on the same commit as angie/Dockerfile and
# vendor/xngin-rs/UPSTREAM.md so the XNAP protocol stays in lockstep.
ARG XNGIN_REF=a9af594e52b27d9dfc871325b4a054ba6720ac63

# Build context is the REPOSITORY ROOT (docker-compose / CI set
# `context: .` + `dockerfile: policy-agent/Dockerfile`) because the agent
# depends on the shared in-repo crates under crates/ (corex-jwks, corex-ssrf, corex-xdp).
FROM rust:1.100-bookworm AS build
ARG XNGIN_REF
WORKDIR /build/policy-agent
# The vendored SDK is a PATH dependency carrying coreX-local extensions
# (ControlSender ban pushes, on_connect) — it must come from the build
# context, not a fresh clone of upstream (upstream lacks the patches).
COPY crates /build/crates
COPY policy-agent/vendor ./vendor
COPY policy-agent/Cargo.toml ./
COPY policy-agent/Cargo.loc[k] ./
COPY policy-agent/src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/xngin /app/data
COPY --from=build /build/policy-agent/target/release/policy-agent /usr/local/bin/policy-agent
ENTRYPOINT ["policy-agent"]
CMD ["--config", "/app/data/policy-agent.json", \
     "--events", "/app/data/policy-agent.log"]
