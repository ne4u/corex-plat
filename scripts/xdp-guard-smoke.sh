#!/bin/sh
# End-to-end smoke test of the xdp-guard loader in a privileged,
# host-networked container: attach to `lo` (generic mode), check /healthz and
# /status, restart to exercise the in-place program replace on the pinned
# link, then `detach --purge`. Then, in a network namespace of its own: a VLAN
# interface, an interface taken out of the configuration, and one that is
# deleted and created again.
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
    if ! command -v clang >/dev/null 2>&1 || ! command -v ip >/dev/null 2>&1; then
      apt-get update -qq >/dev/null &&
      apt-get install -y -qq clang llvm libbpf-dev linux-libc-dev iproute2 >/dev/null
    fi
    mount | grep -q " /sys/fs/bpf " || mount -t bpf bpf /sys/fs/bpf
    cargo build --release -q
    export BIN=/target/release/xdp-guard
    export XDP_GUARD_IFACES=lo XDP_GUARD_ATTACH=generic XDP_GUARD_LISTEN=127.0.0.1:9120
    export XDP_GUARD_STATUS_FILE=/tmp/xdp-status.json

    get() { exec 3<>/dev/tcp/127.0.0.1/9120; printf "GET $1 HTTP/1.0\r\n\r\n" >&3; cat <&3; exec 3<&-; }

    start() { $BIN run & PID=$!; for i in $(seq 1 30); do get /healthz 2>/dev/null | grep -q "200 OK" && return 0; sleep 0.5; done; echo "loader did not become healthy"; kill $PID; return 1; }

    echo "== first start (fresh attach)"
    start
    get /status | tail -1
    get /metrics | grep -E "corex_xdp_up|iface_attached"
    $BIN healthcheck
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
    if $BIN healthcheck 2>/dev/null; then echo "healthy without a loader"; exit 1; fi

    attached() { ip link show "$1" 2>/dev/null | grep -q "prog/xdp"; }
    detached() { ! attached "$1"; }
    unhealthy() { ! $BIN healthcheck 2>/dev/null; }
    expect() { for i in $(seq 1 24); do "$@" && return 0; sleep 0.5; done; echo "FAILED: $*"; exit 1; }
    add_d0() { ip link add d0 type dummy; ip link set d0 up; }
    guard() { XDP_GUARD_IFACES=$1 $BIN run & PID=$!; expect $BIN healthcheck; }
    stop() { kill -TERM $PID; wait $PID || true; }
    interfaces() {
      ip link set lo up
      add_d0
      ip link add link d0 name d0.100 type vlan id 100
      ip link set d0.100 up
      echo "== VLAN interface"
      guard d0.100
      expect attached d0.100
      stop
      expect attached d0.100
      echo "== another interface is configured"
      guard d0
      expect attached d0
      expect detached d0.100
      echo "== the interface is deleted and created again"
      ip link del d0
      expect unhealthy
      add_d0
      expect attached d0
      expect $BIN healthcheck
      stop
      $BIN detach --purge
      expect detached d0
    }
    export -f attached detached unhealthy expect add_d0 guard stop interfaces
    unshare -n bash -euc interfaces
    echo "OK"
  '
