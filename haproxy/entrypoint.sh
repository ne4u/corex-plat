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
    tmp=$(mktemp)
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
apply_bootstrap_stats

if ! haproxy -c -f /app/data/haproxy.cfg; then
    echo "haproxy: /app/data/haproxy.cfg is invalid, backing up and using the bootstrap config" >&2
    mv /app/data/haproxy.cfg "/app/data/haproxy.cfg.broken.$(date +%s)"
    cp /usr/local/etc/haproxy/haproxy.cfg.bootstrap /app/data/haproxy.cfg
    apply_bootstrap_stats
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
    local preempt_line="nopreempt"
    if [ "$preempt" = "true" ] || [ "$preempt" = "1" ] || [ "$preempt" = "yes" ]; then
        preempt_line="preempt"
    fi
    {
        echo "vrrp_instance VI_1 {"
        echo "    state BACKUP"
        echo "    interface $interface"
        echo "    virtual_router_id $vrid"
        echo "    priority $priority"
        echo "    advert_int $advert_int"
        echo "    $preempt_line"
        if [ -n "$auth_pass" ]; then
            echo "    authentication {"
            echo "        auth_type PASS"
            echo "        auth_pass $auth_pass"
            echo "    }"
        fi
        echo "    virtual_ipaddress {"
        echo "        $vip"
        echo "    }"
        echo '    notify_master "/usr/local/bin/keepalived_notify.sh MASTER"'
        echo '    notify_backup "/usr/local/bin/keepalived_notify.sh BACKUP"'
        echo '    notify_fault  "/usr/local/bin/keepalived_notify.sh FAULT"'
        echo "}"
    } > /tmp/keepalived.conf
    keepalived -f /tmp/keepalived.conf --dont-fork --log-console &
}

if [ "${HA_ENABLED:-false}" = "true" ] && [ "${SWARM_MODE:-false}" != "true" ]; then
    start_keepalived
fi

haproxy -c -f /app/data/haproxy.cfg
exec "$@"
