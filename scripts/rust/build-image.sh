#!/usr/bin/env bash
# Pass only the static binary to Docker. Keep the source and Cargo cache local.
set -euo pipefail
image=${1:?expected a local image tag}
version=${2:-dev/unknown}
arch=${3:-amd64}
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT
scripts/rust/build-static.sh "$version" "$context/mosdns" "$arch"
docker build --platform "linux/$arch" --network none -f scripts/rust/Dockerfile -t "$image" "$context"
