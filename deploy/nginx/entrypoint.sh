#!/bin/sh
# Apply desired site files after nginx -t succeeds, then reload.
set -eu

SITES=/data/nginx/sites
DESIRED=/data/nginx/desired
RELOAD=/data/nginx/reload
ERROR=/data/nginx/error

mkdir -p "$SITES" "$DESIRED" /var/log/nginx /var/cache/nginx /run
if ! ls "$SITES"/*.conf >/dev/null 2>&1; then
    printf '# placeholder\n' > "$SITES/00-empty.conf"
fi

apply() {
    tmp=$(mktemp -d)
    mkdir -p "$tmp/sites"
    if [ -d "$DESIRED" ]; then
        cp -a "$DESIRED"/. "$tmp/sites"/ 2>/dev/null || true
    fi
    printf '# placeholder\n' > "$tmp/sites/00-empty.conf"
    sed \
        -e "s#pid /run/nginx.pid;#pid $tmp/nginx.pid;#" \
        -e "s#include /data/nginx/sites/\\*\\.conf;#include $tmp/sites/*.conf;#" \
        /etc/nginx/nginx.conf > "$tmp/nginx.conf"
    if nginx -t -c "$tmp/nginx.conf" >"$tmp/out" 2>&1; then
        find "$SITES" -mindepth 1 -delete
        cp -a "$tmp/sites"/. "$SITES"/
        : > "$ERROR"
        if [ -f /run/nginx.pid ] && kill -0 "$(cat /run/nginx.pid)" 2>/dev/null; then
            nginx -s reload
        fi
    else
        cp "$tmp/out" "$ERROR"
    fi
    rm -rf "$tmp"
}

apply || true
if [ -f "$RELOAD" ]; then
    seen=$(cksum "$RELOAD")
else
    seen=0
fi
nginx &
child=$!
trap 'kill -TERM "$child" 2>/dev/null || true; wait "$child" || true' TERM INT

while kill -0 "$child" 2>/dev/null; do
    if [ -f "$RELOAD" ]; then
        now=$(cksum "$RELOAD")
    else
        now=0
    fi
    if [ "$now" != "$seen" ]; then
        apply || true
        seen=$now
    fi
    sleep 1
done
wait "$child"
