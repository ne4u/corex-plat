FROM ghcr.io/astral-sh/uv:0.14.0 AS uvbin

FROM rust:1.100-slim-trixie AS builder

# Build context is the REPOSITORY ROOT (`context: .`, `dockerfile:
# mcp-gateway-rs/Dockerfile`): the workspace path-depends on the shared crates
# under crates/ (corex-jwks, corex-ssrf).
WORKDIR /build/mcp-gateway-rs

# Install build dependencies.
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev ca-certificates cmake \
    && rm -rf /var/lib/apt/lists/*

# Shared crates first (rarely change).
COPY crates /build/crates

# Copy workspace manifest and crate manifests first for layer caching.
COPY mcp-gateway-rs/Cargo.toml mcp-gateway-rs/Cargo.lock ./
COPY mcp-gateway-rs/crates/core/Cargo.toml crates/core/Cargo.toml
COPY mcp-gateway-rs/crates/scan/Cargo.toml crates/scan/Cargo.toml
COPY mcp-gateway-rs/crates/policy/Cargo.toml crates/policy/Cargo.toml
COPY mcp-gateway-rs/crates/proxy/Cargo.toml crates/proxy/Cargo.toml
COPY mcp-gateway-rs/crates/gateway/Cargo.toml crates/gateway/Cargo.toml

# Create stub source files so dependencies can be cached.
RUN mkdir -p crates/core/src crates/scan/src crates/policy/src crates/proxy/src crates/gateway/src && \
    echo "fn main() {}" > crates/gateway/src/main.rs && \
    touch crates/core/src/lib.rs crates/scan/src/lib.rs crates/policy/src/lib.rs crates/proxy/src/lib.rs

# Build dependencies only (cached layer).
RUN cargo build --release --locked --bin mcp-gateway

# Copy actual source code.
COPY mcp-gateway-rs/crates/ crates/

# Build the gateway binary.
RUN touch crates/core/src/lib.rs crates/scan/src/lib.rs crates/policy/src/lib.rs crates/proxy/src/lib.rs && \
    cargo build --release --locked --bin mcp-gateway

# --- Runtime stage ---
# Must match the builder's Debian version (Trixie) to avoid glibc mismatch.
FROM debian:trixie-slim

# Runtime dependencies include minimal stdio server runtimes. The gateway
# itself never inherits its environment into children; these binaries merely
# make allowlisted `node`/`python3`/`npx` stdio servers usable in the image.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates libssl3t64 nodejs npm python3 python3-pip python-is-python3 \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 mcp \
    && useradd --system --uid 10001 --gid mcp --home /app --shell /usr/sbin/nologin mcp

COPY --from=uvbin /uv /usr/local/bin/uv
COPY --from=uvbin /uvx /usr/local/bin/uvx

WORKDIR /app

COPY --from=builder /build/mcp-gateway-rs/target/release/mcp-gateway /app/mcp-gateway

RUN mkdir -p /app/data/mcp && chown -R mcp:mcp /app
USER mcp

EXPOSE 8089

ENV MCP_GATEWAY_BIND=0.0.0.0:8089
ENV MCP_CONFIG_PATH=/app/data/mcp/config.bundle.json
ENV MCP_EVENTS_LOG_PATH=/app/data/mcp/events.ndjson
ENV RUST_LOG=info

CMD ["/app/mcp-gateway"]
