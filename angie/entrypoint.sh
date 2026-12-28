#!/bin/sh
set -e

# Create a minimal starting Angie configuration if it does not exist.
# The control plane will later generate and replace /app/data/angie.conf
# (same pattern as the old HAProxy image used for haproxy.cfg).
create_minimal_config() {
    mkdir -p /app/data /run/xngin /var/log/angie

    local stats_auth=""
    if [ -n "${ANGIE_STATS_USER:-}" ] && [ -n "${ANGIE_STATS_PASS:-}" ]; then
        stats_auth="        auth_basic \"status\"; auth_basic_user_file /etc/angie/.htpasswd;"
    fi

    cat > /app/data/angie.conf <<EOF
# Minimal bootstrap config — replaced by the control plane on first apply.
user  angie;
worker_processes  auto;
pid  /run/angie.pid;
error_log  /dev/stderr warn;

events {
    # Enough for the messages below. More would only cost memory on every core.
    worker_connections  1024;
}

http {
    include       /etc/angie/mime.types;
    default_type  application/octet-stream;
    access_log    /dev/stdout;

    server {
        listen ${ANGIE_STATS_LISTEN:-8404};
        server_name _;
${stats_auth}
        location /status/ {
            api /status/;
        }
        location /healthz {
            return 200 'angie OK\n';
        }
        location / {
            return 503 'coreX plat — no configuration applied yet\n';
        }
    }

    server {
        listen 80 default_server;
        return 503 'coreX plat — no configuration applied yet\n';
    }
}
EOF
}

if [ ! -f /app/data/angie.conf ]; then
    create_minimal_config
fi

# The password of the status port. A new container does not have the file, so
# every start writes it. It is for Angie's workers, which do not run as root.
#
# Without a password, a missing file is created empty. If the control plane has
# one, so that it is in angie.conf, nobody gets in here either way. But the
# answer is 401 then, which says why, and not 403.
write_status_password() {
    if [ -z "${ANGIE_STATS_USER:-}" ] || [ -z "${ANGIE_STATS_PASS:-}" ]; then
        if [ -n "${ANGIE_STATS_USER:-}" ]; then
            echo "WARNING: ANGIE_STATS_USER set without ANGIE_STATS_PASS; status API unauthenticated." >&2
        fi
        # If that fails, it is no reason not to start.
        [ -e "$1" ] || (: > "$1" && chgrp "$2" "$1" && chmod 640 "$1") 2>/dev/null || true
        return 0
    fi
    hash=$(printf '%s\n' "$ANGIE_STATS_PASS" | openssl passwd -apr1 -stdin)
    (umask 077 && printf '%s\n' "$ANGIE_STATS_USER:$hash" > "$1")
    chgrp "$2" "$1"
    chmod 640 "$1"
}
write_status_password /etc/angie/.htpasswd angie

# Angie does not start when it cannot load the quic_bpf program, and neither
# `angie -t` nor a reload tells. The control plane checks the capabilities that
# this takes, but only on its own node, and they can be gone after an update.
# Without steering, a QUIC connection breaks when a client changes networks or
# Angie reloads. That beats no proxy at all.
#
# This changes angie.conf itself, because a reload reads the file that Angie was
# started with. The note tells why it is not as coreX applied it. The next start
# with the capabilities undoes the change, also on a node that was sent this
# file. Until then such a node is fine: a reload does not change the option.
turn_off_unusable_quic_bpf() {
    on='quic_bpf  on;'
    off='quic_bpf  off;  # on in coreX, but this container lacks the capabilities'
    grep -qx -e "$on" -e "$off" "$1" || return 0
    caps=$(sed -n 's/^CapEff:[[:space:]]*//p' "$2")
    caps=$((0x${caps:-0}))
    line=$on
    # NET_ADMIN (12), PERFMON (38) and BPF (39), or SYS_ADMIN (21)
    if [ $((caps >> 12 & caps >> 38 & caps >> 39 & 1)) = 0 ] && [ $((caps >> 21 & 1)) = 0 ]; then
        line=$off
        echo "WARNING: quic_bpf is turned off in $1: it needs the capabilities NET_ADMIN, PERFMON and BPF, and this container does not have all of them. The next start with them turns it on again." >&2
    fi
    grep -qx "$line" "$1" && return 0
    sed -e "s/^$on\$/$line/" -e "s/^$off\$/$line/" "$1" > "$1.start" && cat "$1.start" > "$1"
    rm -f "$1.start"
}
turn_off_unusable_quic_bpf /app/data/angie.conf /proc/self/status

# The config may still name modules that older images had. The receiver knows
# them, because it can also be sent such a config.
python3 /usr/local/lib/corex/receiver.py --update-config /app/data/angie.conf || true

# Angie removes the sockets it listens on when it stops, but not when it is
# killed. /run/xngin is a volume, so they would still be there, and Angie
# refuses to start ("bind() failed (98: Address already in use)"). Nothing
# listens on them yet. The policy agent's policy.sock is not ours to remove.
rm -f /run/xngin/cx-*.sock

# Remote-node receiver — the backend's dataplane client pushes config
# and reloads over HTTP on :9100 (HA peers + "apply" pushes). Runs as
# a sidecar; only a process in this container can `angie -t` + signal
# the master pid. Skipped when REMOTE_NODE_API_DISABLED is set.
if [ -z "${REMOTE_NODE_API_DISABLED:-}" ]; then
    python3 /usr/local/lib/corex/receiver.py &
fi

# ---------------------------------------------------------------------------
# keepalived (HA mode only)
#
# When HA_ENABLED=true, generate keepalived.conf from environment variables
# and start keepalived in the background. When HA is disabled (the default),
# keepalived is not started at all — preserving single-instance behavior.
# ---------------------------------------------------------------------------
start_keepalived() {
    local vip="${KEEPALIVED_VIP:-}"
    if [ -z "$vip" ]; then
        echo "[keepalived] HA_ENABLED=true but KEEPALIVED_VIP is not set — skipping keepalived" >&2
        return 0
    fi

    local vrid="${KEEPALIVED_VIRTUAL_ROUTER_ID:-51}"
    local priority="${KEEPALIVED_PRIORITY:-100}"
    local interface="${KEEPALIVED_INTERFACE:-eth0}"
    local auth_pass="${KEEPALIVED_AUTH_PASSWORD:-}"
    local advert_int="${KEEPALIVED_ADVERT_INT:-1}"
    local preempt="${KEEPALIVED_PREEMPT:-true}"
    local track_script="${KEEPALIVED_TRACK_SCRIPT:-}"
    local peer_addrs="${KEEPALIVED_PEER_ADDRESSES:-}"

    local preempt_line="nopreempt"
    if [ "$preempt" = "true" ] || [ "$preempt" = "1" ] || [ "$preempt" = "yes" ]; then
        preempt_line="preempt"
    fi

    {
        echo "# Generated by entrypoint.sh from env vars"
        echo "global_defs {"
        echo "    enable_script_security"
        echo "}"
        echo ""

        if [ -n "$track_script" ]; then
            echo "vrrp_script chk_angie {"
            echo "    script \"$track_script\""
            echo "    interval 2"
            echo "    weight -20"
            echo "}"
            echo ""
        fi

        echo "vrrp_instance VI_1 {"
        echo "    state BACKUP"
        echo "    interface $interface"
        echo "    virtual_router_id $vrid"
        echo "    priority $priority"
        echo "    advert_int $advert_int"
        echo "    $preempt_line"
        echo ""

        if [ -n "$auth_pass" ]; then
            echo "    authentication {"
            echo "        auth_type PASS"
            echo "        auth_pass $auth_pass"
            echo "    }"
            echo ""
        fi

        echo "    virtual_ipaddress {"
        echo "        $vip"
        echo "    }"
        echo ""

        # Unicast peers (for environments where multicast is unavailable)
        if [ -n "$peer_addrs" ]; then
            echo "    unicast_peer {"
            for peer in $(echo "$peer_addrs" | tr ',' ' '); do
                echo "        $peer"
            done
            echo "    }"
            echo ""
        fi

        echo '    notify_master "/usr/local/bin/keepalived_notify.sh MASTER"'
        echo '    notify_backup "/usr/local/bin/keepalived_notify.sh BACKUP"'
        echo '    notify_fault  "/usr/local/bin/keepalived_notify.sh FAULT"'
        echo ""

        if [ -n "$track_script" ]; then
            echo "    track_script {"
            echo "        chk_angie"
            echo "    }"
            echo ""
        fi

        echo "}"
    } > /tmp/keepalived.conf

    echo "[keepalived] Starting keepalived (VIP=$vip, VRID=$vrid, priority=$priority)" >&2
    # keepalived needs to run as root for VRRP/raw socket access
    keepalived -f /tmp/keepalived.conf --dont-fork --log-console &
}

if [ "${HA_ENABLED:-false}" = "true" ] && [ "${SWARM_MODE:-false}" != "true" ]; then
    start_keepalived
fi

# Preflight the config that will run (generated or minimal) before exec.
angie -t -c /app/data/angie.conf

exec "$@" -c /app/data/angie.conf
