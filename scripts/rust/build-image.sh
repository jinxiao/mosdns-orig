#!/usr/bin/env bash
# Pass only the static binary to Docker. Keep the source and Cargo cache local.
set -euo pipefail
image=${1:?expected a local image tag}
version=${2:-dev/unknown}
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
scripts/rust/build-static.sh "$version" "$context/mosdns"
docker build --platform linux/amd64 --network none -f scripts/rust/Dockerfile -t "$image" "$context"
