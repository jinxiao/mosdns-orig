这是面向 OpenWrt x86_64 的首个 Rust 正式版（基于 #84、#85 与 `rust-v2026.12.12-rc.1`～`rc.4` 的验证，Refs #86）。本版本仅提供 x86_64 静态构建；原有 Go 全平台稳定版仍独立维护与下载。

### 主要特性与亮点

- **完整原生兼容**：独立 Linux Rust DNS 核心（musl 静态编译，零外部动态库依赖），原生支持 Go 启用的全部 56 个插件入口、124 个公开配置字段与 22 条命令路径，涵盖 UDP/TCP/DoT/DoH/DoQ、转发竞速/轮询/健康检查/流水线/ECS/SOCKS5/bootstrap、分片 LRU 与 Go v3 缓存快照互读、GeoSite/GeoIP 与热重载、Linux `ipset`/`nftset` netlink、`query_summary`/`query_trace`/状态页/Prometheus 指标，以及 OpenWrt procd / systemd / OpenRC 服务管理。
- **高吞吐与低延迟路径**：Linux `recvmmsg`/`sendmmsg` 批量收发（含异步 UDP 批量回包与有界工作协程池）、上游连接池与并发竞速低分配路径、缓存读锁粒度缩减、DNS 线格式 CNAME 直接扫描、合并有序 IP 区间二分查找，以及跳过 `serde_json::Value` 的直出 `query_summary` 日志格式化。
- **GeoSite 内存与启动优化**：启动期跨插件共享多分组 `.dat` 文件偏移索引（启动后释放，零常驻内存）、64 KiB 读取窗口与栈缓冲 ASCII 折叠、连续字节 Arena + 紧凑哈希表域名集合、单遍父域包含归约与点号计数掩码剪枝。
- **相对 `rust-v2026.12.12-rc.4` 的变更**：合入 `main` 主分支并升级 OpenWrt 发布工作流以支持正式版标签，核心 DNS 引擎代码与 `rc.4` 一致。

| 系统 | 选择的文件 | 包管理器 |
| --- | --- | --- |
| OpenWrt 23.05 / 24.10 | `mosdns-orig_2027.1.1-r1_x86_64.ipk` | opkg |
| OpenWrt 25.12 | `mosdns-orig-2027.1.1-r1.x86_64.apk` | apk |

### 安装前

使用 `opkg print-architecture` 或 `apk --print-arch` 确认设备架构为 `x86_64`。下载对应的安装包和 `SHA256SUMS`，在下载目录校验 SHA-256。包未签名，请仅使用本次发布页提供的文件。

Rust 和 Go 版本共用包名 `mosdns-orig`、程序路径 `/usr/bin/mosdns` 与配置路径 `/etc/mosdns/config.yaml`。切换或升级前请备份配置、规则及原版安装包，并停止原服务。不要同时安装两个实现。

### OpenWrt 23.05 / 24.10

```sh
opkg install ./mosdns-orig_2027.1.1-r1_x86_64.ipk
```

### OpenWrt 25.12

```sh
apk add --allow-untrusted ./mosdns-orig-2027.1.1-r1.x86_64.apk
```

### 验证与回退

```sh
mosdns version
cd /etc/mosdns
mosdns config check -c config.yaml
/etc/init.d/mosdns start
logread -e mosdns
```

程序版本应为 `v2027.1.1`。默认配置使用 Google DoH，在 `127.0.0.1:5335` 监听 UDP 和 TCP，不会修改 dnsmasq。先确认上游可达和解析正常，再按需执行 `/etc/init.d/mosdns enable`。

加密上游要求验证可信证书，不支持 `insecure_skip_verify: true`；musl 静态版不包含 CPU/堆/锁 pprof 采样接口（详见 [`rust/PARITY.md`](https://github.com/jinxiao/mosdns-orig/blob/main/rust/PARITY.md)）。回退时先恢复原 DNS 设置，停止服务，卸载当前包并装回 [rust-v2026.12.12-rc.4](https://github.com/jinxiao/mosdns-orig/releases/tag/rust-v2026.12.12-rc.4) 或 Go 稳定版 [v2026.12.11](https://github.com/jinxiao/mosdns-orig/releases/tag/v2026.12.11)，恢复备份配置。若改用 Go，请移除 Rust 专用的 `max_concurrent`。

发布流程对 OpenWrt 23.05 / 24.10 / 25.12 x86_64 根文件系统执行安装、版本、配置检查和 TCP/UDP 监听测试，另对安装包内的程序执行本地解析、缓存与截断后 TCP 重试测试。

[相对 rc.4 的变更](https://github.com/jinxiao/mosdns-orig/compare/rust-v2026.12.12-rc.4...rust-v2027.1.1)
