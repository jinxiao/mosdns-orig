#!/usr/bin/env bash
# Run from the repository root on Linux x86-64 with Docker and musl-tools.
set -euo pipefail
version=v0.0.0-rc.1
image=mosdns-rust:package-test
scripts/openwrt/build.sh amd64 "$version" rust
scripts/openwrt/test-install.sh "$version" rust
scripts/rust/build-image.sh "$image" "$version"
test "$(docker run --rm --network none "$image" version)" = "$version"

# Exercise the default entrypoint and a real lookup without upstream traffic.
dir=$(mktemp -d)
container_id=''
cleanup() {
    if [[ -n $container_id ]]; then
        docker rm -f "$container_id" >/dev/null || true
    fi
    rm -rf "$dir"
}
trap cleanup EXIT
cat > "$dir/config.yaml" <<'YAML'
plugins:
  - tag: local
    type: sequence
    args:
      - exec: black_hole 192.0.2.1 2001:db8::1
  - type: udp_server
    args:
      entry: local
      listen: "127.0.0.1:53"
YAML
container_id=$(docker run -d --network none -v "$dir:/etc/mosdns:ro" "$image")
docker exec "$container_id" sh -ec 'test -s /etc/ssl/certs/ca-certificates.crt'
for _ in {1..10}; do
    if docker exec "$container_id" nslookup -type=A local.test 127.0.0.1 | grep -Fx 'Address: 192.0.2.1'; then
        exit 0
    fi
    sleep 1
done
docker logs "$container_id" >&2
exit 1
