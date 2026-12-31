#!/bin/sh
set -e

mkdir -p /app/data /run/xngin /var/run /app/data/acme-webroot/.well-known/acme-challenge

if [ ! -f /app/data/haproxy.cfg ]; then
    cp /usr/local/etc/haproxy/haproxy.cfg.bootstrap /app/data/haproxy.cfg
fi

if ! haproxy -c -f /app/data/haproxy.cfg; then
    echo "haproxy: /app/data/haproxy.cfg is invalid, backing up and using the bootstrap config" >&2
    mv /app/data/haproxy.cfg "/app/data/haproxy.cfg.broken.$(date +%s)"
    cp /usr/local/etc/haproxy/haproxy.cfg.bootstrap /app/data/haproxy.cfg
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
