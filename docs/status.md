# 解析路径与单次查询追踪

在已有配置的顶层启用管理 API，重启 mosdns，打开 [本机状态页](http://127.0.0.1:9091/status)。如果已有 `api` 段，请合并设置并使用实际端口。

```yaml
api:
  http: "127.0.0.1:9091"
  status: true
```

页面内嵌在 mosdns 中，不需要安装前端服务，也无需添加 `query_trace` 规则。选择 DNS 入口，输入域名，选择 A 或 AAAA，然后点击「开始追踪」或按回车。勾选「仅看实际路径」可以隐藏未走到的分支。「重置」清除页面结果，保留当前入口和记录类型，不会清空 DNS 缓存。

## 读图

- 从顶部的入口沿箭头读图。六边形是判断条件，满足条件走「是」，否则走「否」。例如缓存命中时，「已有应答？」会直接指向「返回应答」。未命中时，沿「否」继续查看后续分流。悬停在节点上可以查看对应的规则编号和脱敏后的标签，编号从 0 开始。
- 追踪后，绿色箭头标出实际经过的分支，灰色表示没有走到，红色标出执行错误。转发节点显示上游标签或编号，✓ 标出采用的应答。「主备分流」会标明尝试过的分支和最终采用的分支。
- 用右上角的按钮缩放或让整张图适应画布。点击百分比恢复原始大小。图过大时可以在画布内滚动。展开「执行记录」查看事件顺序。
- 图中使用启动时加载的配置，包括 `include`。每个入口对应实际绑定的插件。序列引用会就地展开，嵌套过深或大型图中重复引用的子流程可能标为「已折叠」。同一规则被多次调用时，图中汇总本次查询的执行情况。并发分支可能同时执行，页面仅收集入口应答前的事件，后台刷新或迟到的应答可能不在记录中。
- 查询通过所选入口的实际处理器执行。客户端地址取管理 HTTP 连接的对端地址，使用反向代理时一般为代理地址。HTTP DNS 入口使用配置的路径模式。追踪不会建立到本机的 DNS 传输连接，也不携带客户端的 TLS SNI 或自定义 EDNS 选项。因此依赖这些信息的规则可能与其他客户端不同。耗时只计算入口处理过程。
- 图中显示启动时的插件结构。规则文件[热重载](rule-reload.md)后，再次查询就会用上最新生效的规则。变更入口或序列并重启服务后，请刷新页面。

## 不依赖外部 DNS 的示例

将以下配置保存为 `status.yaml`，用 `mosdns config check -c status.yaml` 检查后执行 `mosdns start -c status.yaml`。

```yaml
api:
  http: "127.0.0.1:9091"
  status: true
plugins:
  - tag: local
    type: domain_set
    args:
      exps: [example.test]
  - tag: domestic
    type: sequence
    args:
      - exec: black_hole 192.0.2.12 2001:db8::12
      - exec: return
  - tag: main
    type: sequence
    args:
      - exec: cache 1024
      - matches: has_resp
        exec: accept
      - matches: qname $local
        exec: jump domestic
      - matches: has_resp
        exec: accept
      - exec: reject 3
  - tag: dns_udp
    type: udp_server
    args:
      entry: main
      listen: 127.0.0.1:5353
```

| 操作 | 预期结果 |
| --- | --- |
| 首次查询 `www.example.test` 的 A 记录 | 未命中缓存，跳转到 `domestic`，返回 `192.0.2.12` |
| 立即重复查询 | 命中缓存，执行第一条 `accept`，跳过后面的分流 |
| 查询 `www.example.test` 的 AAAA 记录 | 返回 `2001:db8::12` |
| 查询 `other.invalid` | 域名条件不符，执行 `reject` 并返回 `NXDOMAIN` |

## 访问与隐私

**追踪会发出真实 DNS 查询。** 它可能访问上游、更新缓存、触发日志、限流或 IPSet 等插件。请仅允许可信管理员访问。管理 API 本身不提供身份认证，不要将它直接暴露到公网。推荐绑定回环地址，远程使用 SSH 隧道或经过认证的反向代理。

未设置 `api.http` 时不启动管理服务。设置后，回环地址和 `localhost` 默认启用状态页，其他监听地址需显式设置 `api.status: true`。设为 `false` 可关闭状态页及其两个接口，保留其他管理功能。

- `GET /status/graph` 返回从 DNS 入口可达的插件和规则摘要，不返回原始 YAML、文件路径、上游 URL、证书或完整匹配参数。插件和上游标签可见，请勿在标签中使用密钥。
- `POST /status/trace` 只接受 JSON，例如 `{"entry":0,"name":"www.example.test","type":"A"}`。入口编号对应 `entries` 数组下标，从 0 开始。请求体最多 2 KiB，同时最多 4 个追踪请求。每次最多返回 1024 个追踪事件和 32 条地址或别名，截断时页面会提示。
- 状态页不保存查询历史。普通 DNS 请求不会因为打开页面而开启追踪。运行中的其他插件仍按配置处理请求和记录日志。需要排查真实客户端请求时，可使用[查询追踪日志](query-trace.md)。
