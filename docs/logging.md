# 日志配置

mosdns 使用 Zap。默认以可读文本写入标准错误，不创建日志文件。OpenWrt 上的 procd 会接收标准输出和标准错误，可用 `logread -e mosdns` 查看。希望由系统管理日志时，保留以下配置即可。

```yaml
log:
  level: info
```

## 文件日志示例

需要把日志保存在本地时，在主配置中使用下面的 `log` 段。示例按 5 MiB 轮转，保留两个备份，启用异步写入和重复错误采样。请先确认目标目录存在且服务有写入权限。OpenWrt 的 `/tmp` 通常占用内存，重启后文件会消失。

```yaml
log:
  level: info
  file: /tmp/mosdns.log
  production: true
  rotation:
    enabled: true
    max_size: 5
    max_backups: 2
    max_age: 3
    compress: false
  buffer:
    enabled: true
    size: 64
    flush_interval: 1s
  sampling:
    enabled: true
    initial: 10
    thereafter: 100
```

在服务工作目录执行 `mosdns config check -c config.yaml`。检查会验证参数和组合，不会打开或清理日志文件。启动时才会检查实际路径和文件权限。主配置加载前的诊断仍然写入标准错误。

## 轮转和保留

`rotation` 默认关闭。启用时，`file` 需为本地普通文件路径，不能使用符号链接。新文件按 0600 权限创建。单个文件只应由一个实例管理。不要同时配置其他轮转工具对该路径重命名，进程不会自动跟随外部重命名。

- `max_size` 的单位为 MiB，默认 5。写入下一批会超过上限时先轮转，单条超大记录会完整写入，可能单独超限。
- `max_backups` 默认 2，不含当前文件。`max_age` 的单位为天，默认 0 表示不按时间删除。启动和轮转时同时检查两种限制，仅清理文件名符合本实例备份格式的文件。
- 备份以 `.mosdns-<UTC 时间戳>` 结尾。`compress: true` 使用 gzip 并追加 `.gz`，会增加轮转时的 CPU 和临时空间占用。压缩默认关闭。

## 写入和采样

`buffer` 默认关闭。仅对本地文件路径启用。启用后，单个后台协程按顺序写入、轮转和压缩。`size` 指每块缓冲区的 KiB 数，默认 64，最大 65536。两块缓冲区交替使用，每块不能超过轮转上限。达到半块或到达 `flush_interval`（默认 1s，最小 1ms）会唤醒写入。磁盘持续跟不上时，缓冲区满后写入者会等待。正常退出会排空缓冲、同步并关闭文件，强制终止或断电可能丢失未写入的记录。

默认对相同级别、相同消息的 WARN 和 ERROR 日志采样。每秒先保留前 10 条，之后每 100 条保留 1 条。不同插件、上游和域名可能共享计数。采样用于限制重复日志量，不保证精确计数。需要完整告警时配置 `sampling: {enabled: false}`。INFO 级别的查询摘要不参与采样，开启逐条记录前请估算日志容量。

轮转大小、备份数量、缓冲大小、刷新间隔和两个采样计数指定 0 时使用默认值。修改配置后重启生效。

## 字段和隐私

`production: true` 选择逐行 JSON。使用 `query_summary` 时，按 `uqid` 关联查询。查询摘要和内置查询错误使用顶层字段 `uqid`、`qname`、`qtype`、`qclass`、`elapsed`。有来源地址时包含 `client`，有响应时包含 `rcode`，失败时包含 `error`。原来解析 `query.qname` 等嵌套字段的采集规则需改为顶层字段。JSON 中 `elapsed` 的单位为秒。

转发失败通过从 0 起算的 `upstream_index` 和 `upstream_tag` 定位，不再输出原始上游 URL。DoH 错误保留状态码或错误类别，省略响应正文和请求参数。请求解析告警也会省略原始报文和请求头值。

查询域名、客户端地址和用户设置的标签仍可能写入日志。不要将密钥写入标签或自定义日志消息。显式启用 `debug_print` 会记录完整 DNS 报文，请限制使用范围和日志访问权限。
