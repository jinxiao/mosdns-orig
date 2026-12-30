# 在 OpenWrt 上安装 mosdns-orig

从[发布页](https://github.com/jinxiao/mosdns-orig/releases)下载与设备匹配的包和同一版本的 `checksums.txt`。以设备实际使用的包管理器和架构为准。衍生固件的包管理器可能与同版本的官方固件不同。

| 常见固件 | 查询支持的架构 | 文件后缀 |
| --- | --- | --- |
| OpenWrt 23.05、24.10 | `opkg print-architecture` | `.ipk` |
| OpenWrt 25.12 | `apk --print-arch` | `.apk` |

选择文件名末尾与输出完全匹配的架构，例如 `x86_64`、`aarch64_cortex-a53` 或 `mipsel_24kc`。不要强制安装其他架构的包。以下为构建目标和对应的 OpenWrt 架构。

| 构建目标 | 包架构 |
| --- | --- |
| amd64 | `x86_64` |
| x86 | `i386_pentium4`、`i386_pentium-mmx` |
| arm64 | `aarch64_generic`、`aarch64_cortex-a53`、`aarch64_cortex-a72`、`aarch64_cortex-a76` |
| armv7 | `arm_cortex-a5_vfpv4`、`arm_cortex-a7_neon-vfpv4`、`arm_cortex-a7_vfpv4`、`arm_cortex-a8_vfpv3`、`arm_cortex-a9_neon`、`arm_cortex-a9_vfpv3-d16`、`arm_cortex-a15_neon-vfpv4` |
| armv5（软浮点兼容构建） | `arm_xscale`、`arm_arm926ej-s`、`arm_arm1176jzf-s_vfp`、`arm_cortex-a7`、`arm_cortex-a9` |
| mips | `mips_24kc`、`mips_mips32` |
| mipsle | `mipsel_24kc`、`mipsel_24kc_24kf`、`mipsel_74kc`、`mipsel_mips32` |
| riscv64 | `riscv64_generic` |

## 安装和启动

包名为 `mosdns-orig`，与发行版的 `mosdns` 冲突。若已安装其他版本或 LuCI 插件，先备份配置并检查依赖和文件冲突。包内含独立的 procd 脚本，不提供 LuCI 界面。安装前用 `df -h` 检查临时空间和可写分区的剩余容量。

将选中的一个安装包和校验文件放入同一个空目录，保留原文件名。在该目录中执行以下命令，确认所选文件显示 `OK` 后再安装。

```sh
set -- mosdns-orig*
[ "$#" -eq 1 ] && grep -F "  $1" checksums.txt | sha256sum -c -
```

使用 opkg 的设备执行以下命令。

```sh
opkg install ./mosdns-orig*.ipk
```

使用 apk 的设备执行以下命令。APK 未使用 OpenWrt 官方密钥签名，仅对已从可信发布页下载并核验的本地文件使用 `--allow-untrusted`。

```sh
apk add --allow-untrusted ./mosdns-orig*.apk
```

[默认配置](../scripts/openwrt/config.yaml)使用 Google DoH 作为上游，仅监听 `127.0.0.1:5335` 的 TCP 和 UDP。请按网络情况编辑 `/etc/mosdns/config.yaml`。安装不会修改 dnsmasq 的设置，也不会自动接管设备的 DNS 请求。确认上游可达后按需将 dnsmasq 转发到此端口，避免转发环路。

```sh
cd /etc/mosdns
mosdns config check -c config.yaml
/etc/init.d/mosdns start
logread -e mosdns
/etc/init.d/mosdns enable
```

升级前先备份配置，安装后重新检查配置并执行 `/etc/init.d/mosdns restart`。卸载前先恢复原 DNS 设置，再执行 `/etc/init.d/mosdns stop` 和 `/etc/init.d/mosdns disable`。

## 构建与发布

在 GitHub Actions 中选择 **Release mosdns → Run workflow** 可构建测试包。手动运行和相关 PR 使用 `v0.0.0-rc.1`，产物在 Actions 中保留 7 天，不创建 Release。推送指向 main 历史中提交的正式版或候选版标签后，所有目标构建通过才会由 GoReleaser 将安装包、ZIP 和统一的 `checksums.txt` 发布到同一 Release。

本地复现需要 Linux x86_64、最新稳定版 Go、GNU tar 和 Docker。在仓库根目录运行以下命令。测试目录中只保留一个版本的 x86_64 包。

```sh
scripts/openwrt/build.sh amd64 v0.0.0-rc.1
scripts/openwrt/test-install.sh v0.0.0-rc.1
```

产物位于 `release/openwrt/`。CI 在 OpenWrt 23.05、24.10、25.12 的 x86_64 根文件系统中检查安装、版本、配置及 TCP/UDP 监听。其他架构进行交叉编译和打包检查，未在对应硬件上运行。

## Rust 测试包

在 Linux x86-64 上安装稳定版 Rust、musl-tools、binutils、GNU tar 和 Docker。以下命令从仓库根目录构建静态程序并使用三个 OpenWrt 根文件系统测试安装。构建脚本的第三个参数选择 Rust，省略时仍构建 Go。

```sh
rustup target add x86_64-unknown-linux-musl
scripts/openwrt/build.sh amd64 v0.0.0-rc.1 rust
scripts/openwrt/test-install.sh v0.0.0-rc.1 rust
```

Rust 的 IPK 和 APK 只写入 `release/openwrt-rust/`，不进入默认 Go 发布目录。支持 `amd64` 和 `arm64`。两个实现使用相同的包名、可执行文件和配置路径，不能同时安装。切换前请备份配置并停止原服务。同版本的另一种构建不会自动作为升级安装。测试时目录内只保留一个版本的包。

### 交叉构建 ARM64

在 Linux x86-64 上准备 Zig（测试用 0.14.1）、QEMU 用户态模拟器（`qemu-aarch64`）、Python 3 和前述工具。已有 ARM64 musl 交叉工具链时，可自行配置 Cargo 链接器、C 编译器和归档工具。默认通过 Zig 编译本地依赖，用 Rust 工具链自带的链接器链接。

```sh
rustup target add aarch64-unknown-linux-musl
scripts/openwrt/build.sh arm64 v0.0.0-rc.1 rust
scripts/rust/test-arm64.sh
```

生成 `aarch64_generic`、`aarch64_cortex-a53`、`aarch64_cortex-a72` 和 `aarch64_cortex-a76` 四组 IPK 与 APK。测试脚本另构建 ARM64 容器镜像，逐个比较安装包与镜像中的程序，并用 QEMU 运行 hosts、缓存隔离、UDP 截断后转 TCP 的测试。这里未在 ARM64 路由器上运行包管理器或验证开机启动。
