#!/bin/sh
# keepalived notify script — writes the VRRP state so HA health can report it.
set -e

STATE="${1:-UNKNOWN}"
STATE_FILE="/app/data/keepalived.state"

mkdir -p "$(dirname "$STATE_FILE")"
echo "$STATE" > "$STATE_FILE"
echo "[keepalived] VRRP state -> $STATE" >&2
exit 0
