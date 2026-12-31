#!/usr/bin/env bash
# Run on Linux x86-64. Validate the package payloads without modifying binfmt.
set -euo pipefail
version=v0.0.0-rc.1
image=mosdns-rust:package-test-arm64
scripts/openwrt/build.sh arm64 "$version" rust
scripts/rust/build-image.sh "$image" "$version" arm64

packages="$PWD/release/openwrt-rust"
tmp=$(mktemp -d)
container_id=''
cleanup() {
    if [[ -n $container_id ]]; then
        docker rm "$container_id" >/dev/null || true
    fi
    rm -rf "$tmp"
}
trap cleanup EXIT

test "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")" = linux/arm64
container_id=$(docker create --platform linux/arm64 --network none "$image")
docker cp "$container_id:/usr/bin/mosdns" "$tmp/mosdns"
docker cp "$container_id:/etc/ssl/certs/ca-certificates.crt" "$tmp/ca.crt"
test -s "$tmp/ca.crt"
test "$(qemu-aarch64 "$tmp/mosdns" version)" = "$version"

for arch in aarch64_generic aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76; do
    tar -xOzf "$packages/mosdns-orig_0.0.0-rc.1-r1_$arch.ipk" ./data.tar.gz |
        tar -xOzf - ./usr/bin/mosdns | cmp - "$tmp/mosdns"
    docker run --rm --network none -v "$packages:/packages:ro" \
        alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 \
        sh -ec 'cd /tmp; apk extract --allow-untrusted "/packages/mosdns-orig-0.0.0_rc1-r1.$1.apk" >&2; cat usr/bin/mosdns' \
        sh "$arch" | cmp - "$tmp/mosdns"
done
cat >"$tmp/run" <<'WRAPPER'
#!/bin/sh
exec qemu-aarch64 "$(dirname "$0")/mosdns" "$@"
WRAPPER
chmod +x "$tmp/run"
python3 -B rust/tests/udp.py "$tmp/run" -v -k test_hosts_records \
    -k test_query_flags_and_extended_rcode_cache_isolation -k test_udp_truncation_then_tcp_same_cache
