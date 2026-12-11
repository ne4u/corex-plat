# policy-agent image — unified XNAP decision agent (replaces coraza-spoa).
# Must be pinned to the SAME XNGIN_REF as angie/Dockerfile so the XNAP
# protocol version on both ends stays in lockstep.
ARG XNGIN_REF=main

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
