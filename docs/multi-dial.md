# 为同一个 DNS 上游配置多个 IP

当一个解析服务有多个可用 IP 时，可以在 `forward` 的同一条上游配置里列出这些地址。下面以支持 IPv4 和 IPv6 的 DoH 服务为例。请按实际网络选择可达的地址。

```yaml
plugins:
  - tag: resolver
    type: forward
    args:
      upstreams:
        - tag: public
          addr: https://dns.google/dns-query
          dial_addr:
            - "8.8.8.8"
            - "8.8.4.4"
            - "2001:4860:4860::8888"
            - "2001:4860:4860::8844"
  - type: udp_server
    args:
      listen: "127.0.0.1:5353"
      entry: resolver
```

保存为 `config.yaml` 后，先执行 `mosdns config check -c config.yaml`，再执行 `mosdns start -c config.yaml`。在另一个终端运行 `dig @127.0.0.1 -p 5353 example.org`。预检只检查配置，不探测网络连通性。

## 地址格式

- 原单地址写法 `dial_addr: "8.8.8.8"` 和省略该字段的配置继续按原逻辑处理。单个地址仍可在支持的协议下使用域名。
- 多地址可用 YAML 列表，也可写成 `dial_addr: "8.8.8.8, 8.8.4.4"`。多地址只接受 IP，可混用 IPv4 和 IPv6。显式端口写成 `192.0.2.1:8443` 或 `[2001:db8::1]:8443`。多地址中未指定端口的 IP 使用 `addr` 的端口，若其也未指定则使用协议默认端口。
- 使用同一个服务的地址。DoH、HTTP/3、DoT 和 DoQ 的服务器名和证书校验仍以 `addr` 为准。DoH 的 HTTP Host 和路径不变。普通 UDP 和 TCP 也可以使用多地址。
- 若有多个独立的 DNS 服务，仍应在 `upstreams` 下分条配置，让各自的域名、证书和指标独立。

## 轮换与切换

每次转发轮换首选地址，首次从列表第一项开始。遇到连接、TLS 握手、HTTP 请求等传输错误或本次尝试超时，按列表顺序继续尝试，末尾回到开头。每轮每个候选地址最多选中一次。收到 DNS 应答就结束该轮，包括 NXDOMAIN 和 SERVFAIL。

`forward` 的每次上游查询共用 5 秒时限。剩余时间由尚未尝试的地址均分。配置两个地址时，首地址最多分到约 2.5 秒。若它立即拒绝连接，第二个地址可以使用几乎全部剩余时间。调用方更早超时时，客户端可能更早结束等待。

地址之间各自复用连接，共享一个上游标签和统计。现有的 `concurrent` 仍控制并发转发次数。单次尝试按顺序切换，不会主动并行探测所有 IP。故障地址在之后的轮换中仍会被尝试。
