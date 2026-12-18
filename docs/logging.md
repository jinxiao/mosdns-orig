# 日志配置

mosdns 使用 Zap。默认以 `pretty` 格式写入标准错误，不创建日志文件。OpenWrt 上可以用 `logread -e mosdns` 查看 procd 收集的日志。

```yaml
log:
  level: info
  format: pretty
```

| `log.format` | 输出 | 适用场景 |
| --- | --- | --- |
| `pretty`（默认） | 时间、级别、插件名和 `键=值`，DNS 类型和响应码显示为名称 | 终端查看、OpenWrt 排查 |
| `console` | Zap 控制台文本，制表符分列，末尾附 JSON 字段 | 保留原有文本格式 |
| `json` | 每行一个 JSON 对象 | 日志采集、过滤和统计 |

省略 `format` 和 `production` 时使用 `pretty`。旧配置中显式写了 `production: false` 的继续使用 `console`，写了 `production: true` 的继续使用 `json`。两项同时存在时以 `format` 为准。如果采集程序依赖旧版默认的制表符分隔格式，请在升级前显式设置 `production: false`，升级后可改为 `format: console`。

## 实际日志输出

**要看到每次查询的摘要，需要在处理请求的 sequence 中加入 `query_summary`，并把日志级别设为 `info` 或 `debug`。** 仅设置 `level: info` 不会自动开启查询摘要。把它放在要观察的规则之前，下游规则执行完毕后才会记录结果。

下面是独立的本地测试配置。它只监听回环地址，固定返回 `192.0.2.1`，不访问公网。请勿用它替换生产配置。

```yaml
log:
  level: info
plugins:
  - tag: main
    type: sequence
    args:
      - exec: query_summary
      - exec: black_hole 192.0.2.1
  - tag: dns
    type: udp_server
    args:
      listen: "127.0.0.1:15353"
      entry: main
```

保存为 `demo.yaml`，运行 `mosdns start -c demo.yaml`，在另一终端执行 `dig @127.0.0.1 -p 15353 example.test. A`。切换格式时，在 `level` 同级设置 `format` 并重启。

下面是本地运行 mosdns 采集的日志原文节选。每种格式分别跑了两次，时间和耗时会随运行变化，重启后可能再次出现相同的 `uqid`。

- **正常查询**使用上面的配置，客户端收到 `192.0.2.1`。查询摘要不列出应答 IP，可在 `dig` 的 ANSWER SECTION 中查看。
- **上游拒绝连接**将固定应答换成了名为 `resolver` 的转发插件，唯一的 DoH 上游标记为 `primary`，指向本机未监听的端口。按同一次运行中的 `uqid` 可关联上游告警、查询摘要和入口告警。入口在摘要写出后才生成 SERVFAIL 响应，所以摘要中有 `error`，没有 `status` 或 `rcode`，客户端收到的响应码为 2。

### pretty（默认）

时间使用本地时区，精确到毫秒。`[main.r0]` 是记录摘要的规则。`type=A`、`class=IN` 和 `status=NOERROR` 直接显示 DNS 名称，未知编号保留数字。包含空格的字段值会加引号，换行符会转义。

**启动和正常查询**

```text
2026-12-18 13:20:19.014 [INFO] [dns] udp server started addr=127.0.0.1:15353
2026-12-18 13:20:19.182 [INFO] [main.r0] query summary uqid=1 client=127.0.0.1 domain=example.test. type=A class=IN status=NOERROR elapsed=3.225507ms
```

**上游拒绝连接**

```text
2026-12-18 13:20:19.847 [WARN] [resolver] upstream error uqid=1 domain=example.test. class=IN type=A upstream_index=0 upstream=primary error="connection refused"
2026-12-18 13:20:19.847 [INFO] [main.r0] query summary uqid=1 client=127.0.0.1 domain=example.test. type=A class=IN elapsed=944.557µs error="all upstream servers failed"
2026-12-18 13:20:19.847 [WARN] [dns] entry err uqid=1 client=127.0.0.1 domain=example.test. type=A class=IN elapsed=955.523µs error="all upstream servers failed"
```

### console（制表符分列）

设置 `format: console`。末尾的 `qtype: 1` 表示 A 记录，`qclass: 1` 表示 IN，`rcode: 0` 表示 NOERROR。

**启动和正常查询**

```text
2026-12-18T13:20:19.228Z	INFO	dns	udp server started	{"addr": "127.0.0.1:15353"}
2026-12-18T13:20:19.418Z	INFO	main.r0	query summary	{"uqid": 1, "client": "127.0.0.1", "qname": "example.test.", "qtype": 1, "qclass": 1, "rcode": 0, "elapsed": "3.791927ms"}
```

**上游拒绝连接**

```text
2026-12-18T13:20:20.060Z	WARN	resolver	upstream error	{"uqid": 1, "qname": "example.test.", "qclass": 1, "qtype": 1, "upstream_index": 0, "upstream_tag": "primary", "error": "connection refused"}
2026-12-18T13:20:20.060Z	INFO	main.r0	query summary	{"uqid": 1, "client": "127.0.0.1", "qname": "example.test.", "qtype": 1, "qclass": 1, "elapsed": "860.697µs", "error": "all upstream servers failed"}
2026-12-18T13:20:20.060Z	WARN	dns	entry err	{"uqid": 1, "client": "127.0.0.1", "qname": "example.test.", "qtype": 1, "qclass": 1, "elapsed": "870.221µs", "error": "all upstream servers failed"}
```

### json（逐行 JSON）

设置 `format: json`。`ts` 是 Unix 时间戳，`elapsed` 的单位为秒。

**启动和正常查询**

```jsonl
{"level":"info","ts":1797600019.4411595,"logger":"dns","msg":"udp server started","addr":"127.0.0.1:15353"}
{"level":"info","ts":1797600019.6366847,"logger":"main.r0","msg":"query summary","uqid":1,"client":"127.0.0.1","qname":"example.test.","qtype":1,"qclass":1,"rcode":0,"elapsed":0.000185436}
```

**上游拒绝连接**

```jsonl
{"level":"warn","ts":1797600020.2853308,"logger":"resolver","msg":"upstream error","uqid":1,"qname":"example.test.","qclass":1,"qtype":1,"upstream_index":0,"upstream_tag":"primary","error":"connection refused"}
{"level":"info","ts":1797600020.2854276,"logger":"main.r0","msg":"query summary","uqid":1,"client":"127.0.0.1","qname":"example.test.","qtype":1,"qclass":1,"elapsed":0.000702758,"error":"all upstream servers failed"}
{"level":"warn","ts":1797600020.285437,"logger":"dns","msg":"entry err","uqid":1,"client":"127.0.0.1","qname":"example.test.","qtype":1,"qclass":1,"elapsed":0.000713303,"error":"all upstream servers failed"}
```

## 文件日志示例

需要把日志保存在本地时，在主配置中使用下面的 `log` 段。示例按 5 MiB 轮转，保留两个备份，启用异步写入和重复错误采样。请先创建专用日志目录，确保只有运行 mosdns 的账户能写入，并避免让其他用户替换父目录。OpenWrt 的 `/var/log` 通常位于内存中，重启后文件会消失。

```yaml
log:
  level: info
  file: /var/log/mosdns/mosdns.log
  format: json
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

`rotation` 默认关闭。启用时，`file` 需指向本地普通文件，不能使用符号链接。文件路径也可写成 `file:/var/log/mosdns/mosdns.log` 或 `file:///var/log/mosdns/mosdns.log`。新文件按 0600 权限创建。单个文件只应由一个实例管理。不要同时配置其他轮转工具对该路径重命名，进程不会自动跟随外部重命名。

- `max_size` 的单位为 MiB，默认 5。写入下一批会超过上限时先轮转，单条超大记录会完整写入，可能单独超限。如果重命名失败，本批日志写入失败，下一批会重新检查文件大小并在需要时重试轮转。请检查目录写入权限和剩余空间。
- `max_backups` 默认 2，不含当前文件。`max_age` 的单位为天，默认 0 表示不按时间删除。启动和轮转时同时检查两种限制，仅清理文件名符合本实例备份格式的文件。
- 备份以 `.mosdns-<UTC 时间戳>` 结尾。`compress: true` 使用 gzip 并追加 `.gz`，会增加轮转时的 CPU 和临时空间占用。压缩默认关闭。压缩时先写入 `.gz.tmp`，完成后通过硬链接发布 `.gz`，再删除原件。不支持硬链接或压缩失败时会保留未压缩的备份。重启后会清理残留的临时文件，同一时间戳存在两种备份时优先保留原件。

## 写入和采样

`buffer` 默认关闭。仅对本地文件路径启用。启用后，单个后台协程按顺序写入、轮转和压缩。`size` 指每块缓冲区的 KiB 数，默认 64，最大 65536。两块缓冲区交替使用，每块不能超过轮转上限。达到半块或到达 `flush_interval`（默认 1s，最小 1ms）会唤醒写入。磁盘持续跟不上时，缓冲区满后写入者会等待。运行期间发生监听失败等异常时，实例会先按配置记录 ERROR 级别的退出原因。退出时会排空缓冲、同步并关闭文件，强制终止或断电可能丢失未写入的记录。

默认对相同级别、相同消息的 WARN 和 ERROR 日志采样。每秒先保留前 10 条，之后每 100 条保留 1 条。不同插件、上游和域名可能共享计数。采样用于限制重复日志量，不保证精确计数。只调整 `initial` 或 `thereafter` 时采样仍然开启。需要完整告警时配置 `sampling: {enabled: false}`。INFO 级别的查询摘要不参与采样，开启逐条记录前请估算日志容量。

轮转大小、备份数量、缓冲大小、刷新间隔和两个采样计数指定 0 时使用默认值。修改配置后重启生效。

## 字段和隐私

在 `console` 和 `json` 中，查询摘要和内置查询错误使用顶层字段 `uqid`、`qname`、`qtype`、`qclass`、`elapsed`。有来源地址时包含 `client`，有响应时包含 `rcode`，失败时包含 `error`。原来解析 `query.qname` 等嵌套字段的采集规则需改为顶层字段。`pretty` 中对应的 `qname`、`qtype`、`qclass` 和 `rcode` 分别显示为 `domain`、`type`、`class` 和 `status`。

转发失败通过从 0 起算的 `upstream_index` 和 `upstream_tag`（`pretty` 中为 `upstream`）定位，不再输出原始上游 URL。DoH 错误保留状态码或错误类别，省略响应正文和请求参数。请求解析告警也会省略原始报文和请求头值。

查询域名、客户端地址和用户设置的标签仍可能写入日志。不要将密钥写入标签或自定义日志消息。显式启用 `debug_print` 会记录完整 DNS 报文，请限制使用范围和日志访问权限。
