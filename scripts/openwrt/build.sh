#!/usr/bin/env bash
# Run from the repository root on Linux with Go or Rust, GNU tar and Docker.
set -euo pipefail
umask 022

target=${1:?expected a build target}
tag=${2:?expected a release tag}
if [[ ! $tag =~ ^v([0-9]+\.[0-9]+\.[0-9]+)(-rc\.([0-9]+))?$ ]]; then
    echo "Invalid mosdns release tag: $tag" >&2
    exit 1
fi
version=${BASH_REMATCH[1]}
rc=${BASH_REMATCH[3]}
ipk_version=$version${rc:+~rc$rc}-r1
apk_version=$version${rc:+_rc$rc}-r1

# Each label is an OpenWrt package architecture. Reuse the same static
# executable only for CPUs that support the selected Go instruction set.
export CGO_ENABLED=0 GOOS=linux
case "$target" in
    amd64)
        export GOARCH=amd64 GOAMD64=v1
        arches=(x86_64) ;;
    x86)
        export GOARCH=386 GO386=softfloat
        arches=(i386_pentium4 i386_pentium-mmx) ;;
    riscv64)
        export GOARCH=riscv64
        arches=(riscv64_generic) ;;
    arm64)
        export GOARCH=arm64 GOARM64=v8.0
        arches=(aarch64_generic aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76) ;;
    armv7)
        export GOARCH=arm GOARM=7
        arches=(arm_cortex-a7_neon-vfpv4 arm_cortex-a7_vfpv4 arm_cortex-a5_vfpv4 arm_cortex-a8_vfpv3 arm_cortex-a9_vfpv3-d16 arm_cortex-a9_neon arm_cortex-a15_neon-vfpv4) ;;
    armv5)
        export GOARCH=arm GOARM=5,softfloat
        arches=(arm_xscale arm_arm926ej-s arm_arm1176jzf-s_vfp arm_cortex-a7 arm_cortex-a9) ;;
    mips)
        export GOARCH=mips GOMIPS=softfloat
        arches=(mips_24kc mips_mips32) ;;
    mipsle)
        export GOARCH=mipsle GOMIPS=softfloat
        arches=(mipsel_24kc mipsel_24kc_24kf mipsel_74kc mipsel_mips32) ;;
    *) echo "Unknown target: $target" >&2; exit 1 ;;
esac

engine=${3:-go}
case "$engine" in
    go)
        go version
        test "$(go env CGO_ENABLED)" = 0
        out="$PWD/release/openwrt" ;;
    rust)
        if [[ $target != amd64 ]]; then
            echo "Rust packaging currently requires amd64" >&2
            exit 1
        fi
        out="$PWD/release/openwrt-rust" ;;
    *) echo "Unknown engine: $engine" >&2; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
root="$tmp/root"
mkdir -p "$out" "$tmp/control" "$tmp/ipk" "$root/usr/bin"
if [[ $engine == rust ]]; then
    scripts/rust/build-static.sh "$tag" "$root/usr/bin/mosdns"
    "$root/usr/bin/mosdns" config check -c scripts/openwrt/config.yaml
else
    go build -mod=readonly -trimpath -ldflags "-s -w -X main.version=$tag" -o "$root/usr/bin/mosdns" .
fi
install -Dm755 scripts/openwrt/mosdns-init-openwrt "$root/etc/init.d/mosdns"
install -Dm644 scripts/openwrt/config.yaml "$root/etc/mosdns/config.yaml"

# opkg expects three members in a gzipped tar, including a separate control archive.
pack() {
    tar --format=gnu --numeric-owner --owner=0 --group=0 --sort=name -czf "$@"
}
echo 2.0 > "$tmp/ipk/debian-binary"
echo /etc/mosdns/config.yaml > "$tmp/control/conffiles"
pack "$tmp/ipk/data.tar.gz" -C "$root" .
size=$(gzip -dc "$tmp/ipk/data.tar.gz" | wc -c)
for arch in "${arches[@]}"; do
    cat > "$tmp/control/control" <<CONTROL
Package: mosdns-orig
Version: $ipk_version
Architecture: $arch
Depends: ca-bundle, procd
Conflicts: mosdns
Section: net
Priority: optional
Maintainer: jinxiao
License: GPL-3.0-or-later
Installed-Size: $size
Description: Programmable DNS forwarder
CONTROL
    pack "$tmp/ipk/control.tar.gz" -C "$tmp/control" .
    # Avoid a tilde in the GitHub asset name. Keep it in the opkg version for ordering.
    ipk="$out/mosdns-orig_${version}${rc:+-rc.$rc}-r1_$arch.ipk"
    pack "$tmp/package.ipk" -C "$tmp/ipk" ./debian-binary ./data.tar.gz ./control.tar.gz
    tar -xOzf "$tmp/package.ipk" ./control.tar.gz | tar -xOzf - ./control | grep -Fx "Architecture: $arch"

    # Use apk-tools v3. Copy into the container to give files root ownership.
    apk="$out/mosdns-orig-$apk_version.$arch.apk"
    docker run --rm --network none -v "$root:/payload:ro" \
        alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2 \
        sh -ec '
            cp -R /payload /pkg
            apk mkpkg --files /pkg --info name:mosdns-orig --info "version:$1" \
                --info "arch:$2" --info "depends:ca-bundle procd !mosdns" \
                --info license:GPL-3.0-or-later --info "description:Programmable DNS forwarder" \
                --info url:https://github.com/jinxiao/mosdns-orig --output /tmp/mosdns.apk
            apk verify --allow-untrusted /tmp/mosdns.apk >&2
            cat /tmp/mosdns.apk
        ' sh "$apk_version" "$arch" > "$tmp/package.apk"
    test -s "$tmp/package.apk"
    mv "$tmp/package.ipk" "$ipk"
    mv "$tmp/package.apk" "$apk"
done
