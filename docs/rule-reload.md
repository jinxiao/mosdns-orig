# 域名和 IP 规则热重载

`domain_set`、`ip_set` 可以独立开启定时检查和手动重载。默认只在启动时加载一次。

```yaml
api:
  http: "127.0.0.1:9091"
plugins:
  - tag: domains
    type: domain_set
    args:
      files: [domains.txt]
      auto_reload: true
      reload_interval: 60
      manual_reload: true
  - tag: clients
    type: ip_set
    args:
      files: [clients.txt]
      manual_reload: true
  - tag: main
    type: sequence
    args:
      - matches:
          - client_ip $clients
          - qname $domains
        exec: reject 3
      - exec: black_hole 192.0.2.1
  - type: udp_server
    args:
      listen: "127.0.0.1:5353"
      entry: main
```

启动前在工作目录准备两个文件。将 `example.test` 写入 `domains.txt`，将 `127.0.0.1` 写入 `clients.txt`。从本机查询 `example.test` 的 A 记录将得到 NXDOMAIN。清空任意一个文件并重载对应集合，再查会得到 `192.0.2.1`。

- `auto_reload: true` 时，每隔 `reload_interval` 秒检查文件标识、修改时间和大小。间隔省略或为 0 时使用 60 秒。文件属性变化后重新解析整个集合。
- `manual_reload: true` 时，启用该集合的 HTTP POST 接口。即使文件属性未变化也会重新读取。需配置 `api.http`。
- 两种模式都需要至少一个规则文件，可通过 `files` 或 [`geosite`、`geoip`](geodata.md) 指定。可单独开启其中一种，也可同时使用。直接在匹配器中引用的 `&文件名` 不会自动重载，请改用上述命名集合。

```sh
curl -i -X POST http://127.0.0.1:9091/plugins/domains/reload
curl -i -X POST http://127.0.0.1:9091/plugins/clients/reload
```

成功返回 HTTP 204。读取或解析失败时返回 HTTP 500，错误详情写入服务日志，原有规则继续生效。定时检查在下次轮询时重试。首次启动时文件必须存在且格式正确。

每次按单个集合切换，已引用该集合的匹配器也会看到更新。`sets` 引用的子集合独立更新。不会清空 DNS 缓存。空文本文件是有效的空规则集，空的 GeoSite 或 GeoIP 文件会导致加载失败，建议先写好临时文件，再以同一文件系统内的重命名替换原文件，避免读到尚未写完的内容。
