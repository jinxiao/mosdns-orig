#!/usr/bin/env bash
# Run at the repository root. Share Cargo's cache between packaging jobs.
set -euo pipefail
version=${1:?expected a version}
dest=${2:?expected an output path}
arch=${3:-amd64}
runner=()
case "$arch" in
    amd64)
        target=x86_64-unknown-linux-musl
        if [[ $(uname -m) != x86_64 ]]; then
            runner=(qemu-x86_64)
        fi ;;
    arm64)
        target=aarch64-unknown-linux-musl
        if [[ $(uname -m) != aarch64 ]]; then
            runner=(qemu-aarch64)
            # A configured cross compiler takes precedence over Zig.
            if [[ -z ${CC_aarch64_unknown_linux_musl:-} ]] && ! command -v aarch64-linux-musl-gcc >/dev/null; then
                command -v zig >/dev/null || { echo "Install Zig or an ARM64 musl toolchain" >&2; exit 1; }
                export CC_aarch64_unknown_linux_musl="$PWD/scripts/rust/zig-cc"
                export AR_aarch64_unknown_linux_musl="$PWD/scripts/rust/zig-ar"
            fi
            export CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER="${CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER:-rust-lld}"
        fi ;;
    *) echo "Unsupported Rust target: $arch" >&2; exit 1 ;;
esac
if (( ${#runner[@]} )); then
    command -v "${runner[0]}" >/dev/null || { echo "Install ${runner[0]} for cross tests" >&2; exit 1; }
fi
output=${CARGO_TARGET_DIR:-"$PWD/rust/target"}
CARGO_PROFILE_RELEASE_CODEGEN_UNITS="${CARGO_PROFILE_RELEASE_CODEGEN_UNITS:-1}" \
CARGO_PROFILE_RELEASE_STRIP="${CARGO_PROFILE_RELEASE_STRIP:-symbols}" \
MOSDNS_BUILD_VERSION="$version" cargo build --locked --release \
    --manifest-path rust/Cargo.toml --target-dir "$output" --target "$target" --bin mosdns-rust
bin="$output/$target/release/mosdns-rust"
elf=$(LC_ALL=C readelf -l -d "$bin")
if grep -Eq 'INTERP|NEEDED' <<< "$elf"; then
    echo "Expected a static musl executable" >&2
    exit 1
fi
test "$("${runner[@]}" "$bin" version)" = "$version"
if [[ -n ${4:-} ]]; then
    "${runner[@]}" "$bin" config check -c "$4"
fi
install -Dm755 "$bin" "$dest"
