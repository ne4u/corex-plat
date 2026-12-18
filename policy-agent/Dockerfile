# policy-agent image — unified XNAP decision agent (replaces coraza-spoa).
# Keep XNGIN_REF on the same commit as angie/Dockerfile and
# vendor/xngin-rs/UPSTREAM.md so the XNAP protocol stays in lockstep.
ARG XNGIN_REF=4a1f7090f0a558d029f4f5d3dcc55da3dac9a432

FROM rust:1.94-bookworm AS build
ARG XNGIN_REF
WORKDIR /build
# The vendored SDK is a PATH dependency carrying coreX-local extensions
# (ControlSender ban pushes, on_connect) — it must come from the build
# context, not a fresh clone of upstream (upstream lacks the patches).
COPY vendor ./vendor
COPY Cargo.toml ./
COPY Cargo.loc[k] ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /run/xngin /app/data
COPY --from=build /build/target/release/policy-agent /usr/local/bin/policy-agent
ENTRYPOINT ["policy-agent"]
CMD ["--config", "/app/data/policy-agent.json", \
     "--events", "/app/data/policy-agent.log"]
