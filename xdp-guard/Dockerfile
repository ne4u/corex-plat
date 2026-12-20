# xdp-guard image — XDP host-defense sidecar (opt-in compose profile `xdp`).
#
# Build context is the REPOSITORY ROOT (`context: .`, `dockerfile:
# xdp-guard/Dockerfile`): the loader path-depends on crates/corex-xdp, which
# is shared with policy-agent.
FROM rust:1.100-slim-trixie AS build
# clang compiles bpf/xdp_guard.bpf.c from build.rs; libbpf-dev provides the
# bpf_helpers.h / bpf_endian.h headers, linux-libc-dev the kernel UAPI.
RUN apt-get update && apt-get install -y --no-install-recommends \
        clang llvm libbpf-dev linux-libc-dev ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build/xdp-guard
COPY crates /build/crates
COPY shared/ja4t-golden.json /build/shared/ja4t-golden.json
COPY xdp-guard/Cargo.toml xdp-guard/Cargo.loc[k] xdp-guard/build.rs ./
COPY xdp-guard/bpf ./bpf
COPY xdp-guard/src ./src
# A missing/failed BPF build must fail the image, not ship an empty object.
ENV XDP_GUARD_REQUIRE_BPF=1
RUN cargo build --release

FROM debian:trixie-slim
COPY --from=build /build/xdp-guard/target/release/xdp-guard /usr/local/bin/xdp-guard
# Runs as root with a narrow capability set (BPF, NET_ADMIN, PERFMON,
# SYS_RESOURCE) and host networking; see docker-compose.yml.
ENTRYPOINT ["xdp-guard"]
CMD ["run"]
