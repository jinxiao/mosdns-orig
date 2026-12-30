#!/usr/bin/env bash
# Run at the repository root. Share Cargo's cache between packaging jobs.
set -euo pipefail
version=${1:?expected a version}
dest=${2:?expected an output path}
target=x86_64-unknown-linux-musl
output=${CARGO_TARGET_DIR:-"$PWD/rust/target"}
MOSDNS_BUILD_VERSION="$version" cargo build --locked --release \
    --manifest-path rust/Cargo.toml --target-dir "$output" --target "$target" --bin mosdns-rust
bin="$output/$target/release/mosdns-rust"
elf=$(LC_ALL=C readelf -l -d "$bin")
if grep -Eq 'INTERP|NEEDED' <<< "$elf"; then
    echo "Expected a static musl executable" >&2
    exit 1
fi
install -Dm755 "$bin" "$dest"
test "$("$dest" version)" = "$version"
