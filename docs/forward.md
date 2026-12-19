# 上游选择、查询超时与自动恢复

如果常有一个上游无响应，可以用两个独立的上游竞速。下面将整次转发限制在 2 秒内，任一方先返回 NOERROR 或 NXDOMAIN 就结束查询，取消另一路。请替换成你信任且网络可达的解析服务。竞速会让多个服务收到同一域名。

```yaml
api:
  http: "127.0.0.1:9091"
  status: true
plugins:
  - tag: resolver
    type: forward
    args:
      strategy: race
      concurrent: 2
      timeout_ms: 2000
      retries: 0
      health_check:
        enabled: true
        failure_threshold: 3
        interval_ms: 5000
        timeout_ms: 1500
        domain: "."
      upstreams:
        - tag: first
          addr: "223.5.5.5"
        - tag: second
          addr: "119.29.29.29"
  - type: udp_server
    args:
      listen: "127.0.0.1:5353"
      entry: resolver
```

保存为 `forward.yaml`，用 `mosdns config check -c forward.yaml` 离线检查。执行 `mosdns start -c forward.yaml` 后，在另一终端运行 `dig @127.0.0.1 -p 5353 example.org`。打开[本机状态页](http://127.0.0.1:9091/status)查看上游统计。管理接口请仅向可信网络开放。

## 轮询和重试

若想减少发包，把上例 `args` 下的前四项换成下面的设置，保留 `health_check` 和 `upstreams`。

```yaml
strategy: round_robin
concurrent: 1
timeout_ms: 2000
retries: 1
```

首个请求先问 first，第二个请求先问 second。首轮最多用 1 秒，超时就换下一个可用上游。若首轮仅花 20 毫秒就遇到连接拒绝，下一轮还可用约 1980 毫秒。收到有效 DNS 应答就不重试。只有一个可用上游时，显式开启的重试可能再次选中它。

| `forward.args` 参数 | 默认值 | 行为 |
| --- | --- | --- |
| `strategy` | `race` | `race` 随机选起点，按列表顺序选取可用上游。`round_robin` 从首项开始轮换，每轮只问一个，不能设置 `concurrent > 1`。每处指定标签的调用独立轮换。 |
| `concurrent` | 1 | 每轮最多同时问 3 个不同的上游条目。非正数按 1 处理。简写 `exec: forward 223.5.5.5 119.29.29.29` 默认最多 3 个，重复地址只选一次。引用已有组时重复标签也只选一次。 |
| `timeout_ms` | 5000 | 整次转发的毫秒预算，1–60000，0 使用默认值。调用方更早截止时，以其截止时间为准。普通 DNS 入口默认给整条处理链 5 秒，单独调高此项不会延长入口时限。 |
| `retries` | 0 | 额外轮数，0–3。仅在一轮没有任何有效 DNS 应答时继续。剩余预算按剩余轮数均分。下一轮从上轮选取位置之后开始，到末尾再回到开头。 |

- NOERROR 包括没有所查类型记录的 NODATA。收到 SERVFAIL、REFUSED 等其他有效应答时，继续等本轮其他上游。如果没等到 NOERROR 或 NXDOMAIN，就采用已收到的最后一份有效应答。无有效应答且预算或轮数用尽时，转发返回错误，直接作为入口时客户端收到 SERVFAIL。
- 上游条目中的 `idle_timeout` 控制空闲连接的保留时间，单位是秒。UDP 在同一轮内可能每秒重发，旧连接重连和[同一上游的多个 IP](multi-dial.md)切换也在该轮预算内。逻辑轮数不能直接换算成网络包数。
- 真实超时后，复用的 UDP 和流水线 TCP 连接停止接收新请求，已有请求结束后再关闭。另一上游获胜造成的取消不会触发超时摘除。

## 健康检查

`health_check.enabled` 默认为 `false`。启用后，只有连续发生传输失败、超时、报文损坏或应答不匹配才会暂时摘除该上游。任一有效 DNS 应答都会清零连续失败数，包括 NXDOMAIN 和 SERVFAIL。探测验证的是 DNS 通信能力，无法判断答案是否符合业务预期。主动取消不计失败，所以一直在竞速中被取消的慢上游可能仍显示健康。

| `health_check` 参数 | 默认值 | 行为 |
| --- | --- | --- |
| `failure_threshold` | 3 | 连续失败的上游尝试次数，最小 1。同一请求的不同重试轮次分别计数。 |
| `interval_ms` | 5000 | 摘除后或上次探测失败后，至少等待此毫秒数再探测，范围 100–86400000。 |
| `timeout_ms` | 2000 | 每次恢复探测的独立毫秒预算，范围 1–60000。 |
| `domain` | `.` | 只向已摘除的上游查询此域名的 A 记录。默认查询根域，使用自定义域名时请考虑域名披露。 |

数值字段填 0 使用默认值。每组最多并行探测 3 个上游，每个上游同一时间最多探测一次。收到有效应答即恢复。全部被摘除时新请求立即返回 `no healthy upstream available`，不会为每个客户端触发探测。健康状态由同一组内对应的上游条目共享，重启后重置。

## 观察失败原因

[状态页](status.md)展示有效应答的平均延迟和已完成尝试中的超时比例，排除主动取消和恢复探测。API 的 `/metrics` 提供以下 Prometheus 指标，前缀均为 `mosdns_forward_`。上游级指标只注册有标签的上游。

| 指标后缀 | 含义 |
| --- | --- |
| `healthy` | 可选为 1，已摘除或正在探测为 0。未启用检查时固定为 1。 |
| `query_total`、`canceled_total` | 启动的尝试总数，以及其中主动取消的次数。取消不会产生上游错误警告。 |
| `err_total`、`timeout_total` | 失败的尝试总数，以及其中超时的次数。可结合 `upstream error` 日志里的标签和错误摘要定位。 |
| `response_latency_millisecond` | 有效 DNS 应答的延迟直方图，单位毫秒。 |
| `all_failed_total` | 按转发组统计最终未得到有效应答的查询次数，含全部摘除，排除主动取消。部分上游失败但仍得到应答时不会增加。 |
