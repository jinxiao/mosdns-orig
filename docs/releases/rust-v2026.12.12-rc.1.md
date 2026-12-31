这是 Rust 分支首次面向 OpenWrt x86_64 的预发布，基于 #84 和 #85。仅提供 x86_64 静态构建。Go 稳定版仍可独立下载。

| 系统 | 选择的文件 | 包管理器 |
| --- | --- | --- |
| OpenWrt 24.10 | `mosdns-orig_2026.12.12-rc.1-r1_x86_64.ipk` | opkg |
| OpenWrt 25.12 | `mosdns-orig-2026.12.12_rc1-r1.x86_64.apk` | apk |

### 安装前

使用 `opkg print-architecture` 或 `apk --print-arch` 确认设备架构。下载对应的包和 `SHA256SUMS`，在下载目录检查所选文件的 SHA-256。包未签名，请仅使用本次发布页提供的文件。

Rust 和 Go 版本共用包名 `mosdns-orig`、程序路径 `/usr/bin/mosdns` 与配置路径 `/etc/mosdns/config.yaml`。切换前备份配置、规则及原版安装包，停止原服务。不要同时安装两个实现。

### OpenWrt 24.10

```sh
opkg install ./mosdns-orig_2026.12.12-rc.1-r1_x86_64.ipk
```

### OpenWrt 25.12

```sh
apk add --allow-untrusted ./mosdns-orig-2026.12.12_rc1-r1.x86_64.apk
```

### 验证与回退

```sh
mosdns version
cd /etc/mosdns
mosdns config check -c config.yaml
/etc/init.d/mosdns start
logread -e mosdns
```

程序版本应为 `v2026.12.12-rc.1`。默认配置使用 Google DoH，在 `127.0.0.1:5335` 监听 UDP 和 TCP，不会修改 dnsmasq。先确认上游可达和解析正常，再按需执行 `/etc/init.d/mosdns enable`。

加密上游需要可信证书，不支持关闭证书验证。特殊签名报文和运行时分析仍有局限。回退时先恢复原 DNS 设置，停止服务，卸载预发布包并装回原版本，恢复备份配置。若改用 Go，请移除 Rust 专用的 `max_concurrent`。

发布流程对 x86_64 根文件系统执行安装、版本、配置检查和 TCP/UDP 监听测试，另对安装包内的程序执行本地解析、缓存与截断后 TCP 重试测试。
