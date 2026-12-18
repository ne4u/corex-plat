#!/bin/sh
# End-to-end smoke test of the xdp-guard loader in a privileged,
# host-networked container: attach to `lo` (generic mode), check /healthz and
# /status, restart to exercise the in-place program replace on the pinned
# link, then `detach --purge`.
#
# Usage: scripts/xdp-guard-smoke.sh   (needs Docker; any Linux kernel >= 5.10)
set -eu

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${XDP_GUARD_TEST_IMAGE:-rust:1.98-slim-trixie}"

docker run --rm --privileged --network host \
  -v "$ROOT":/src \
  -v xdpg-target:/target \
  -v xdpg-cargo:/usr/local/cargo/registry \
  -e CARGO_TARGET_DIR=/target \
  -e XDP_GUARD_REQUIRE_BPF=1 \
  -w /src/xdp-guard \
  "$IMAGE" bash -euc '
    if ! command -v clang >/dev/null 2>&1; then
      apt-get update -qq >/dev/null &&
      apt-get install -y -qq clang llvm libbpf-dev linux-libc-dev >/dev/null
    fi
    mount | grep -q " /sys/fs/bpf " || mount -t bpf bpf /sys/fs/bpf
    cargo build --release -q
    BIN=/target/release/xdp-guard
    export XDP_GUARD_IFACES=lo XDP_GUARD_ATTACH=generic XDP_GUARD_LISTEN=127.0.0.1:9120
    export XDP_GUARD_STATUS_FILE=/tmp/xdp-status.json

    get() { exec 3<>/dev/tcp/127.0.0.1/9120; printf "GET $1 HTTP/1.0\r\n\r\n" >&3; cat <&3; exec 3<&-; }

    start() { $BIN run & PID=$!; for i in $(seq 1 30); do get /healthz 2>/dev/null | grep -q "200 OK" && return 0; sleep 0.5; done; echo "loader did not become healthy"; kill $PID; return 1; }

    echo "== first start (fresh attach)"
    start
    get /status | tail -1
    get /metrics | grep -E "corex_xdp_up|iface_attached"
    test -e /sys/fs/bpf/corex-xdp/links/lo || { echo "link not pinned"; exit 1; }
    for m in ban_v4 ban_v6 cidr_v4 cidr_v6 allow_v4 allow_v6 ja4t_ban guard_ports config stats; do
      test -e /sys/fs/bpf/corex-xdp/$m || { echo "map $m not pinned"; exit 1; }
    done
    sleep 6; test -s /tmp/xdp-status.json || { echo "status file not written"; exit 1; }
    kill -TERM $PID; wait $PID || true
    test -e /sys/fs/bpf/corex-xdp/links/lo || { echo "link must survive a restart"; exit 1; }

    echo "== second start (in-place replace on the pinned link)"
    start
    get /status | tail -1 | grep -q "\"replaced\":true" || { echo "expected replaced:true"; exit 1; }
    kill -TERM $PID; wait $PID || true

    echo "== detach --purge"
    $BIN detach --purge
    test ! -e /sys/fs/bpf/corex-xdp/links/lo || { echo "link still pinned"; exit 1; }
    echo "OK"
  '
