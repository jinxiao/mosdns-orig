这是面向 OpenWrt x86_64 的第二个 Rust 预发布候选版，基于 #84 和 #85。仅提供 x86_64 静态构建。Go 稳定版仍可独立下载。

### 相比 rc.1 的变更

- **异步 UDP 转发批量回包与协程池复用**：按监听器复用有界工作协程池，并将同一调度周期内完成的异步 UDP 回包合并通过 `sendmmsg` 批量发出；`max_concurrent` 满载时在入口同步返回 `SERVFAIL`，跳过无谓的任务分配与派发。
- **依赖去重与静态体积裁剪**：统一 `hashbrown`、`rustix`、`linux-raw-sys` 与直连 `rand` 版本，移除未使用的 YAML 序列化特性，并在静态构建中默认启用单代码生成单元与符号表裁剪（静态可执行文件体积约减少 33%，压缩安装包体积约减少 23%）。

| 系统 | 选择的文件 | 包管理器 |
| --- | --- | --- |
| OpenWrt 24.10 | `mosdns-orig_2026.12.12-rc.2-r1_x86_64.ipk` | opkg |
| OpenWrt 25.12 | `mosdns-orig-2026.12.12_rc2-r1.x86_64.apk` | apk |

### 安装前

使用 `opkg print-architecture` 或 `apk --print-arch` 确认设备架构。下载对应的包和 `SHA256SUMS`，在下载目录检查所选文件的 SHA-256。包未签名，请仅使用本次发布页提供的文件。

Rust 和 Go 版本共用包名 `mosdns-orig`、程序路径 `/usr/bin/mosdns` 与配置路径 `/etc/mosdns/config.yaml`。切换或升级前备份配置、规则及原版安装包，停止原服务。不要同时安装两个实现。

### OpenWrt 24.10

```sh
opkg install ./mosdns-orig_2026.12.12-rc.2-r1_x86_64.ipk
```

### OpenWrt 25.12

```sh
apk add --allow-untrusted ./mosdns-orig-2026.12.12_rc2-r1.x86_64.apk
```

### 验证与回退

```sh
mosdns version
cd /etc/mosdns
mosdns config check -c config.yaml
/etc/init.d/mosdns start
logread -e mosdns
```

程序版本应为 `v2026.12.12-rc.2`。默认配置使用 Google DoH，在 `127.0.0.1:5335` 监听 UDP 和 TCP，不会修改 dnsmasq。先确认上游可达和解析正常，再按需执行 `/etc/init.d/mosdns enable`。

加密上游需要可信证书，不支持关闭证书验证。特殊签名报文和运行时分析仍有局限。回退时先恢复原 DNS 设置，停止服务，卸载当前包并装回 [rust-v2026.12.12-rc.1](https://github.com/jinxiao/mosdns-orig/releases/tag/rust-v2026.12.12-rc.1) 或原 Go 稳定版，恢复备份配置。若改用 Go，请移除 Rust 专用的 `max_concurrent`。

发布流程对 x86_64 根文件系统执行安装、版本、配置检查和 TCP/UDP 监听测试，另对安装包内的程序执行本地解析、缓存与截断后 TCP 重试测试。

[相对 rc.1 的变更](https://github.com/jinxiao/mosdns-orig/compare/rust-v2026.12.12-rc.1...rust-v2026.12.12-rc.2)
