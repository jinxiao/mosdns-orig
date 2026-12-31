这是面向 OpenWrt x86_64 的第四个 Rust 预发布候选版，基于 #84 和 #85。仅提供 x86_64 静态构建。Go 稳定版仍可独立下载。

### 相比 rc.3 的变更

- **上游连接池、UDP 转发与并发竞速优化**：精简上游池化连接分配与 UDP 发送热路径，减少并发上游竞速时的报文复制与调度开销。
- **缓存锁粒度、CNAME 扫描与集合匹配优化**：缩短缓存命中路径持锁范围，支持在 DNS 线格式报文上直接扫描压缩/转义 CNAME 目标，并将 `ip_set` 升级为合并后的有序区间二分查找。
- **`query_summary` 日志直出优化**：直接格式化输出查询摘要日志，避免经由 `serde_json::Value` 构造中间对象树，同时保持字段顺序和转义行为与 Go 一致。
- **GeoSite 解析、共享索引与 Arena 域名集合优化**：为多分组 `.dat` 文件引入启动期跨插件共享偏移索引（启动后自动释放，零常驻开销），扩大读取窗口并优化 ASCII 大小写折叠与属性解析；域名集合改用连续字节 Arena 与紧凑哈希表存储，配合单遍父域包含归约和点号计数掩码剪枝，显著降低大规则集内存占用并提升启动与匹配性能。无配置格式或对外行为变化。

| 系统 | 选择的文件 | 包管理器 |
| --- | --- | --- |
| OpenWrt 24.10 | `mosdns-orig_2026.12.12-rc.4-r1_x86_64.ipk` | opkg |
| OpenWrt 25.12 | `mosdns-orig-2026.12.12_rc4-r1.x86_64.apk` | apk |

### 安装前

使用 `opkg print-architecture` 或 `apk --print-arch` 确认设备架构。下载对应的包和 `SHA256SUMS`，在下载目录检查所选文件的 SHA-256。包未签名，请仅使用本次发布页提供的文件。

Rust 和 Go 版本共用包名 `mosdns-orig`、程序路径 `/usr/bin/mosdns` 与配置路径 `/etc/mosdns/config.yaml`。切换或升级前备份配置、规则及原版安装包，停止原服务。不要同时安装两个实现。

### OpenWrt 24.10

```sh
opkg install ./mosdns-orig_2026.12.12-rc.4-r1_x86_64.ipk
```

### OpenWrt 25.12

```sh
apk add --allow-untrusted ./mosdns-orig-2026.12.12_rc4-r1.x86_64.apk
```

### 验证与回退

```sh
mosdns version
cd /etc/mosdns
mosdns config check -c config.yaml
/etc/init.d/mosdns start
logread -e mosdns
```

程序版本应为 `v2026.12.12-rc.4`。默认配置使用 Google DoH，在 `127.0.0.1:5335` 监听 UDP 和 TCP，不会修改 dnsmasq。先确认上游可达和解析正常，再按需执行 `/etc/init.d/mosdns enable`。

加密上游需要可信证书，不支持关闭证书验证。特殊签名报文和运行时分析仍有局限。回退时先恢复原 DNS 设置，停止服务，卸载当前包并装回 [rust-v2026.12.12-rc.3](https://github.com/jinxiao/mosdns-orig/releases/tag/rust-v2026.12.12-rc.3) 或原 Go 稳定版，恢复备份配置。若改用 Go，请移除 Rust 专用的 `max_concurrent`。

发布流程对 x86_64 根文件系统执行安装、版本、配置检查和 TCP/UDP 监听测试，另对安装包内的程序执行本地解析、缓存与截断后 TCP 重试测试。

[相对 rc.3 的变更](https://github.com/jinxiao/mosdns-orig/compare/rust-v2026.12.12-rc.3...rust-v2026.12.12-rc.4)
