这是面向 OpenWrt x86_64 的 Rust 预发布候选版 `v2027.1.2-rc.1`（基于 `rust` 分支，Refs #92），用于实机验证 #16、#19、#21、#23 四项增强特性。仅提供 x86_64 静态构建；Rust 正式版 [`rust-v2027.1.1`](https://github.com/jinxiao/mosdns-orig/releases/tag/rust-v2027.1.1) 与 Go 稳定版仍可独立下载。

### 相比 `rust-v2027.1.1` 的变更

- **热门域名缓存预取与后台刷新**（Refs #16 / PR #88）：命名 `cache` 新增 `prefetch_threshold`、`prefetch_window` 与 `prefetch_ratio`（默认关闭）。热点非空成功应答临近过期时直接返回当前有效记录并复用去重后台队列刷新；刷新失败保留原有效缓存；启用预取的缓存额外暴露 `mosdns_cache_prefetch_{hit,total,err}_total` 指标。
- **按规则控制缓存读写与按域名清理**（Refs #19 / PR #89）：序列新增 `cache_read $tag`、`cache_write $tag` 与 `no_cache`，支持命中继续处理与跳过特定应答写回；管理接口 `GET /plugins/<tag>/flush` 支持 `?domain=<name>&subdomains=<bool>&qtype=<num|A|AAAA|...>` 按 DNS label 边界选择性清理并返回 `{"removed":N}`（不传 `domain` 时保持原全量清空与空正文）。
- **沿 CNAME 链重新匹配分流规则**（Refs #21 / PR #90）：新增命名插件 `cname_follow`（`exec`、`max_depth` 1–32 默认 8、`mode: any|only_cname|with_address`、`flatten` 默认 `false`）。支持多跳与跨跳环路/深度保护，区分仅 CNAME 与含终点地址的应答，保留无终点地址应答的 CNAME 链；开启可选扁平化时按整链最小 TTL 钳制，并在客户端带 `DO=1` 或应答含 `AD`/DNSSEC 记录时自动跳过扁平化。
- **改进 IPSet 与 NFTSet 重复写入和过期刷新**（Refs #23 / PR #91）：区分已存在元素（`-IPSET_ERR_EXIST`/`-EEXIST` 视为幂等成功，不再触发误报警告或 `nftset` 返回 `SERVFAIL`）与真实内核错误；向后兼容扩展第 4 段（`ipset`）与第 6 段（`nftset`）可选刷新/超时语法（`refresh`、`<秒数>`、`timeout=<秒数>`、`no_refresh`），自动兼容无超时集合并支持新旧内核刷新与单应答地址/前缀去重。

| 系统 | 选择的文件 | 包管理器 |
| --- | --- | --- |
| OpenWrt 23.05 / 24.10 | `mosdns-orig_2027.1.2-rc.1-r1_x86_64.ipk` | opkg |
| OpenWrt 25.12 | `mosdns-orig-2027.1.2_rc1-r1.x86_64.apk` | apk |

### 安装前

使用 `opkg print-architecture` 或 `apk --print-arch` 确认设备架构为 `x86_64`。下载对应的安装包和 `SHA256SUMS`，在下载目录检查所选文件的 SHA-256。包未签名，请仅使用本次发布页提供的文件。

Rust 和 Go 版本共用包名 `mosdns-orig`、程序路径 `/usr/bin/mosdns` 与配置路径 `/etc/mosdns/config.yaml`。切换或升级前备份配置、规则及原版安装包，停止原服务。不要同时安装两个实现。

### OpenWrt 23.05 / 24.10

```sh
opkg install ./mosdns-orig_2027.1.2-rc.1-r1_x86_64.ipk
```

### OpenWrt 25.12

```sh
apk add --allow-untrusted ./mosdns-orig-2027.1.2_rc1-r1.x86_64.apk
```

### 验证与回退

```sh
mosdns version
cd /etc/mosdns
mosdns config check -c config.yaml
/etc/init.d/mosdns start
logread -e mosdns
```

程序版本应为 `v2027.1.2-rc.1`。默认配置使用 Google DoH，在 `127.0.0.1:5335` 监听 UDP 和 TCP，不会修改 dnsmasq。先确认上游可达、解析及新特性规则正常，再按需执行 `/etc/init.d/mosdns enable`。

所有新特性均为显式启用（opt-in），原配置可直接平滑升级。回退时先恢复原 DNS 设置，停止服务，卸载当前预发布包并装回 [rust-v2027.1.1](https://github.com/jinxiao/mosdns-orig/releases/tag/rust-v2027.1.1) 或 Go 稳定版 [v2026.12.11](https://github.com/jinxiao/mosdns-orig/releases/tag/v2026.12.11)，恢复备份配置（若退回旧版请移除本次新增的配置项）。

发布流程对 OpenWrt 23.05 / 24.10 / 25.12 x86_64 根文件系统执行安装、版本、配置检查和 TCP/UDP 监听测试，另对安装包内的程序执行本地解析、缓存与截断后 TCP 重试测试。

[相对 rust-v2027.1.1 的变更](https://github.com/jinxiao/mosdns-orig/compare/rust-v2027.1.1...rust-v2027.1.2-rc.1)
