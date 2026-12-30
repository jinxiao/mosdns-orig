#!/usr/bin/env bash
# Exercise both OpenWrt package managers on the native GitHub runner architecture.
set -euo pipefail
tag=${1:?expected a release tag}
case "${2:-go}" in
    go) packages="$PWD/release/openwrt" ;;
    rust) packages="$PWD/release/openwrt-rust" ;;
    *) echo "Unknown engine: $2" >&2; exit 1 ;;
esac
check_install() {
    docker run --rm --network none -v "$packages:/packages:ro" \
        "openwrt/rootfs:$1" sh -ec '
            mkdir -p /var/lock
            if command -v opkg >/dev/null; then
                opkg install /packages/*_x86_64.ipk
            else
                apk add --no-network --allow-untrusted /packages/*.x86_64.apk
            fi
            test "$(mosdns version)" = "$1"
            test -x /etc/init.d/mosdns
            sh -n /etc/init.d/mosdns
            cd /etc/mosdns
            mosdns config check -c config.yaml
            mosdns start -d /etc/mosdns -c ./config.yaml &
            pid=$!
            sleep 1
            netstat -ln | grep "^tcp .*127[.]0[.]0[.]1:5335 "
            netstat -ln | grep "^udp .*127[.]0[.]0[.]1:5335 "
            kill "$pid"
            wait "$pid"
        ' sh "$tag"
}
check_install x86-64-23.05.5@sha256:a44cce5d8f3619e30b0b7cf74e236d4e62cb3bf118953f57e044dc684d7cfc36
check_install x86-64-24.10.5@sha256:46c12e45e9071aa5afb23ee0a1cda75e6a34f49eb0cf4f6fd171c6be2ce0162f
check_install x86-64-25.12.0@sha256:1a7f3e9c66e6b77d4014b7e37ffbee7edf114275dc6f1811314a572e11a8e636
