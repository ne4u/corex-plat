#!/bin/sh
set -e

mkdir -p /app/data /run/xngin /var/run /app/data/acme-webroot/.well-known/acme-challenge

if [ ! -f /app/data/haproxy.cfg ]; then
    cp /usr/local/etc/haproxy/haproxy.cfg.bootstrap /app/data/haproxy.cfg
fi

# The bootstrap stats listener follows the same bind and credentials as Angie.
# An applied config is left alone: the control plane writes those directives.
apply_bootstrap_stats() {
    cfg=/app/data/haproxy.cfg
    grep -q "no configuration applied yet" "$cfg" || return 0
    listen=$(printf '%s' "${ANGIE_STATS_LISTEN:-8404}" | tr -cd 'A-Za-z0-9_.:[]-')
    [ -n "$listen" ] || listen=8404
    case "$listen" in
        *:*) bind="$listen" ;;
        *) bind="*:$listen" ;;
    esac
    user=${ANGIE_STATS_USER:-}
    pass=${ANGIE_STATS_PASS:-}
    auth=""
    if [ -n "$user" ] && [ -n "$pass" ]; then
        plain=$(printf '%s' "$user$pass" | tr -d '\000-\037\177')
        case "$user" in *:*) plain="" ;; esac
        if [ "$plain" = "$user$pass" ]; then
            auth="    stats auth '$(printf '%s' "$user:$pass" | sed "s/'/'\\\\''/g")'"
        else
            # HAProxy cannot check this login, so nobody gets in.
            echo "haproxy: the stats page is closed: ANGIE_STATS_USER has a colon, or one of the two a control character" >&2
            auth="    http-request deny unless { path /healthz }"
        fi
    fi
    # In the same folder, so that another container never sees half a file.
    tmp=$(mktemp "$cfg.XXXXXX")
    # Not with -v, where awk gives backslashes a meaning.
    AUTH="$auth" awk -v bind="$bind" '
        BEGIN { auth = ENVIRON["AUTH"] }
        $1 == "frontend" && $2 == "stats" { in_stats=1 }
        in_stats && $1 == "bind" { print "    bind " bind; next }
        in_stats && ($1 == "stats" && $2 == "auth" || $1 == "http-request" && $2 == "deny") { next }
        in_stats && $1 == "stats" && $2 == "uri" {
            print
            if (auth != "") print auth
            next
        }
        in_stats && $1 == "frontend" && $2 != "stats" { in_stats=0 }
        { print }
    ' "$cfg" > "$tmp"
    mv "$tmp" "$cfg"
}

# A config that worked can fail for a while: a certificate folder on shared
# storage that is not there yet, an address that another node still has. So it
# is not thrown away. Visitors get a 503 page, and as soon as the config is
# valid again, HAProxy takes it. A new Apply ends the wait.
CFG=/app/data/haproxy.cfg
WAITING=/app/data/haproxy.cfg.waiting
is_bootstrap() {
    grep -q "no configuration applied yet" "$1"
}
# Whether visitors of this container still get the 503 page. Only configs of the
# control plane have a `cx:stats`.
serves_bootstrap() {
    rows=$(echo "show stat" | socat -t 5 - UNIX-CONNECT:/var/run/haproxy.sock 2>/dev/null) || return 1
    printf '%s\n' "$rows" | grep -q '^bootstrap,' && ! printf '%s\n' "$rows" | grep -q '^cx:stats,'
}
retry_config() {
    other=0
    # A refused Apply is undone within seconds, and brings the 503 page back.
    while [ "$other" -lt 30 ] && sleep "${HAPROXY_RETRY_SECONDS:-10}"; do
        if is_bootstrap "$CFG"; then
            other=0
            haproxy -c -f "$WAITING" >/dev/null 2>&1 || continue
            # The control plane and the receiver write under this lock. One of
            # them may have been faster, and its config is the newer one.
            (
                flock 9
                is_bootstrap "$CFG" && mv "$WAITING" "$CFG"
            ) 9>>/app/data/.config_write.lock || continue
        else
            other=$((other + 1))
            # Another container with this folder may have put the config back.
            # It only reloads itself.
            serves_bootstrap && haproxy -c -f "$CFG" >/dev/null 2>&1 || continue
        fi
        echo "haproxy: $CFG is valid now, reloading" >&2
        # The shell of this script becomes HAProxy's master.
        kill -USR2 "$1"
    done
    rm -f "$WAITING"
}
# One container at a time, because others with this folder may start right now.
# They read the config without the lock, so it is only replaced as a whole, and
# never by one that is not valid.
(
    flock -w 60 9 || true
    if is_bootstrap "$CFG"; then
        # From a start that was still waiting, maybe of another container.
        if [ -f "$WAITING" ] && haproxy -c -f "$WAITING"; then mv "$WAITING" "$CFG"; fi
    elif ! haproxy -c -f "$CFG"; then
        cp "$CFG" "$WAITING"
        cp /usr/local/etc/haproxy/haproxy.cfg.bootstrap "$CFG.new"
        mv "$CFG.new" "$CFG"
    fi
    apply_bootstrap_stats
    if [ -f "$WAITING" ] && is_bootstrap "$CFG"; then
        echo "haproxy: the config is invalid at the moment, see above. Visitors get a 503 page until it is valid or a new one is applied." >&2
    fi
) 9>>/app/data/.config_write.lock
if [ -f "$WAITING" ]; then
    retry_config $$ &
fi

python3 /usr/local/lib/corex/acme_http01.py &

if [ -z "${REMOTE_NODE_API_DISABLED:-}" ]; then
    python3 /usr/local/lib/corex/receiver.py &
fi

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
            echo "vrrp_script chk_haproxy {"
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
            echo "        chk_haproxy"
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

haproxy -c -f /app/data/haproxy.cfg
exec "$@"
