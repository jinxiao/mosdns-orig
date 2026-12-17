# 追踪一条 DNS 查询

`query_trace` 是默认关闭的 sequence 动作。把它放到入口序列前面，通过 `matches` 选择需要排查的请求。从规则命中之后开始，追踪事件会写入 info 日志，使用同一个 `uqid` 关联。仅提高日志等级不会打开追踪。

将下面的配置保存为 `trace.yaml`，按需替换示例中的上游地址。

```yaml
log:
  level: info
  production: true

plugins:
  - tag: remote
    type: forward
    args:
      upstreams:
        - tag: resolver
          addr: 1.1.1.1
  - tag: main
    type: sequence
    args:
      - matches: qname full:example.com
        exec: query_trace
      - exec: cache 1024
      - matches: has_resp
        exec: accept
      - exec: $remote
  - type: udp_server
    args:
      entry: main
      listen: 127.0.0.1:5353
```

执行 `mosdns start -c trace.yaml`，再用 `dig @127.0.0.1 -p 5353 example.com` 连续查询两次。若第一次收到可缓存的应答，第二次通常会直接命中缓存。要改为按客户端追踪，可把匹配条件换成 `matches: client_ip 192.0.2.10`。去掉整个追踪规则即可关闭。省略 `matches` 会追踪所有经过该规则的请求。

| 日志消息 | 含义 |
| --- | --- |
| `trace rule` | `sequence` 中第 `rule` 条规则的动作及结果。结果为 `match`、`skip` 或 `error`，条件未通过或匹配器出错时带 `matcher` 编号，普通动作返回错误时会在 `match` 之后记录 `error`。 |
| `trace cache` | `miss` 未命中，`hit` 命中，`lazy_hit` 命中过期缓存，`skip` 跳过查询。缓存命中后是否结束取决于后续规则。 |
| `trace upstream` | 每次发起转发的插件名、上游编号 `index` 和可选标签 `tag`。 |
| `trace selected` | 本次 forward 采用的上游和返回码。 |
| `trace fallback` | 主分支或备用分支开始执行时记录 `start`，采用该分支的应答时记录 `selected`。 |
| `trace result` | 入口处理器生成的最终 DNS 响应码 `rcode` 和从查询开始计算的 `elapsed`。 |

编号均从 0 开始。并行分支和缓存后台刷新继承开启追踪时的查询 ID，可能在入口返回后继续记录。一个查询可能产生多条 `trace selected`，最终结果以 `trace result` 为准。只在子分支中开启追踪时，不会为外层入口添加结果日志。

追踪事件会记录域名和可用的客户端 IP，不记录上游 URL、规则参数或报文正文。请避免将凭据用作插件名或标签，并在排查结束后关闭追踪。
