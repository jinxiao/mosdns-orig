这是面向 OpenWrt x86_64 的 Rust 预发布候选版 `v2027.1.2-rc.4`（基于 `rust` 分支），仅提供 x86_64 静态构建；Rust 正式版 [`rust-v2027.1.1`](https://github.com/jinxiao/mosdns-orig/releases/tag/rust-v2027.1.1) 与 Go 稳定版仍可独立下载。

### 相比 `rust-v2027.1.2-rc.3` 的变更

- **修复 `api.auth` 完整配置解码报错**（Closes #112 / PR #113）：在 [`rust/src/config/decode.rs`](https://github.com/jinxiao/mosdns-orig/blob/rust/rust/src/config/decode.rs) 的弱类型白名单中补齐 `session_ttl_hours`、`protect_status`、`protect_plugins`、`protect_metrics`、`tokens`、`auth`、`token` 与 `name`，修复配置 `session_ttl_hours: 168` 或 `protect_*` 时被误转为字符串导致 `invalid type: string "168", expected u64` 的问题，并补充回归测试。

### 相对 `rust-v2027.1.1` 累计包含的增强特性

- **热门域名缓存预取与后台刷新**（Refs #16 / PR #88）：`prefetch_threshold`、`prefetch_window`、`prefetch_ratio` 及可选预取指标 `mosdns_cache_prefetch_{hit,total,err}_total`。
- **按规则控制缓存读写与按域名清理**（Refs #19 / PR #89）：`cache_read $tag`、`cache_write $tag`、`no_cache` 与 `GET /plugins/<tag>/flush?domain=...&subdomains=...&qtype=...`。
- **沿 CNAME 链重新匹配分流规则**（Refs #21 / PR #90）：`cname_follow` 插件（`exec`、`max_depth`、`mode`、`flatten` 含最小 TTL 钳制与 DNSSEC 保护）。
- **改进 IPSet 与 NFTSet 重复写入和过期刷新**（Refs #23 / PR #91）：区分 `-EEXIST`/`-IPSET_ERR_EXIST` 与真实内核错误、可选超时刷新并兼容无超时集合、单应答地址/前缀去重。
- **`/metrics` 新增运行版本指标**（Refs #94 / PR #95）：Go 与 Rust 同步在 Prometheus `/metrics` 中默认暴露 `mosdns_build_info{version="<version>"} 1`。
- **依赖与代码两轮精简**（Refs #98 / PR #99、Refs #100 / PR #101）：移除 `tls-parser`、`prost`、`procfs`、`toml`、`indexmap`、`hyper-rustls` 6 个直接外部依赖。
- **管理 API 统一鉴权、API Token 与 Web UI 控制台**（Refs #102 / PR #107、Refs #103 / PR #106、Refs #104 / PR #108、Refs #105 / PR #109）：支持 `api.auth` 统一鉴权与持久化管理员、API Token（`read`/`admin`）、首次 3 步初始化引导界面、统一权限策略面板、缓存管理面板（概览/分页查询/精细清理/快照导入导出）与 DNS 追踪本地缓存命中标识。

| 系统 | 选择的文件 | 包管理器 |
| --- | --- | --- |
| OpenWrt 23.05 / 24.10 | `mosdns-orig_2027.1.2-rc.4-r1_x86_64.ipk` | opkg |
| OpenWrt 25.12 | `mosdns-orig-2027.1.2_rc4-r1.x86_64.apk` | apk |

### 安装前

使用 `opkg print-architecture` 或 `apk --print-arch` 确认设备架构为 `x86_64`。下载对应的安装包和 `SHA256SUMS`，在下载目录检查所选文件的 SHA-256。包未签名，请仅使用本次发布页提供的文件。

Rust 和 Go 版本共用包名 `mosdns-orig`、程序路径 `/usr/bin/mosdns` 与配置路径 `/etc/mosdns/config.yaml`。切换或升级前备份配置、规则及原版安装包，停止原服务。不要同时安装两个实现。

### OpenWrt 23.05 / 24.10

```sh
/etc/init.d/mosdns stop
opkg install --force-reinstall ./mosdns-orig_2027.1.2-rc.4-r1_x86_64.ipk
```

### OpenWrt 25.12

```sh
/etc/init.d/mosdns stop
apk add --allow-untrusted ./mosdns-orig-2027.1.2_rc4-r1.x86_64.apk
```

### 验证与回退

```sh
mosdns version
cd /etc/mosdns
mosdns config check -c config.yaml
/etc/init.d/mosdns restart
curl -s http://127.0.0.1:9091/metrics | grep mosdns_build_info
logread -e mosdns
```

程序版本应为 `v2027.1.2-rc.4`，`/metrics` 中应输出 `mosdns_build_info{version="v2027.1.2-rc.4"} 1`。默认配置使用 Google DoH，在 `127.0.0.1:5335` 监听 UDP 和 TCP，不会修改 dnsmasq。

回退时先恢复原 DNS 设置，停止服务，卸载当前预发布包并装回 [rust-v2027.1.2-rc.3](https://github.com/jinxiao/mosdns-orig/releases/tag/rust-v2027.1.2-rc.3)、[rust-v2027.1.1](https://github.com/jinxiao/mosdns-orig/releases/tag/rust-v2027.1.1) 或 Go 稳定版 [v2026.12.11](https://github.com/jinxiao/mosdns-orig/releases/tag/v2026.12.11)。

发布流程对 OpenWrt 23.05 / 24.10 / 25.12 x86_64 根文件系统执行安装、版本、配置检查和 TCP/UDP 监听测试，另对安装包内的程序执行本地解析、缓存与截断后 TCP 重试测试。

[相对 rc.3 的变更](https://github.com/jinxiao/mosdns-orig/compare/rust-v2027.1.2-rc.3...rust-v2027.1.2-rc.4)
