#!/bin/sh
set -e

# Generate a self-signed TLS certificate for the frontend Angie server if one
# does not already exist. For production, mount your CA-signed certs at
# /etc/angie/tls/frontend.crt and /etc/angie/tls/frontend.key.
TLS_DIR=/etc/angie/tls
CERT_FILE=$TLS_DIR/frontend.crt
KEY_FILE=$TLS_DIR/frontend.key

if [ ! -f "$CERT_FILE" ] || [ ! -f "$KEY_FILE" ]; then
    echo "Generating self-signed TLS certificate for frontend..."
    mkdir -p "$TLS_DIR"
    openssl req -x509 -newkey rsa:4096 -nodes \
        -keyout "$KEY_FILE" \
        -out "$CERT_FILE" \
        -days 365 \
        -subj "/CN=localhost" \
        -addext "subjectAltName=DNS:localhost,IP:127.0.0.1" \
        2>/dev/null
    chmod 600 "$KEY_FILE"
fi

# Point Angie at this container's resolver: 127.0.0.11 on Docker/Swarm,
# the kube-dns ClusterIP on Kubernetes. The api upstream uses
# `server api:8000 resolve` so Angie re-looks up the service — without
# this, Angie caches the container IP from startup and 502s after recreate.
ANGIE_CONF=/etc/angie/http.d/default.conf
RESOLVER=$(awk '/^nameserver/{print $2}' /etc/resolv.conf | tr '\n' ' ' | sed 's/ *$//')
if [ -n "$RESOLVER" ] && [ -f "$ANGIE_CONF" ]; then
    sed -i "s/^resolver .*/resolver $RESOLVER valid=5s ipv6=off;/" "$ANGIE_CONF"
    echo "Angie resolver set to: $RESOLVER"
fi

# host:port of the API. Angie's resolver ignores the search domains, so on
# Kubernetes this has to be a full name, which the Helm chart sets.
if [ -n "$API_UPSTREAM" ] && [ -f "$ANGIE_CONF" ]; then
    case "$API_UPSTREAM" in
        *[!A-Za-z0-9.:_-]*) echo "API_UPSTREAM must be host:port, not: $API_UPSTREAM" >&2; exit 1 ;;
    esac
    sed -i "s/^    server .* resolve;/    server $API_UPSTREAM resolve;/" "$ANGIE_CONF"
    echo "API upstream set to: $API_UPSTREAM"
fi

exec "$@"
