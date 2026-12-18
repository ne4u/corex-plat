#!/bin/sh
# Run xdp-guard's BPF_PROG_TEST_RUN kernel tests in a privileged container.
#
# Needs Docker with a Linux kernel >= 5.10 that allows BPF (any recent Linux
# host; Docker Desktop's VM also works for these tests since they do not
# attach to a real NIC). Usage: scripts/xdp-guard-kernel-test.sh
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${XDP_GUARD_TEST_IMAGE:-rust:1.98-slim-trixie}"

docker run --rm --privileged \
  -v "$ROOT":/src \
  -v xdpg-target:/target \
  -v xdpg-cargo:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/target \
  -e XDP_GUARD_REQUIRE_BPF=1 \
  -e XDP_GUARD_PRIVILEGED=1 \
  -w /src/xdp-guard \
  "$IMAGE" sh -c '
    if ! command -v clang >/dev/null 2>&1; then
      apt-get update -qq >/dev/null &&
      apt-get install -y -qq clang llvm libbpf-dev linux-libc-dev >/dev/null
    fi
    mount | grep -q " /sys/fs/bpf " || mount -t bpf bpf /sys/fs/bpf
    cargo test --test prog_test_run -- --test-threads=1
  '
