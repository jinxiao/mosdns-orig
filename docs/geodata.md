# 原生加载 GeoSite 和 GeoIP

将兼容 V2Ray / Xray 的 [GeoSiteList 和 GeoIPList](https://github.com/v2fly/v2ray-core/blob/master/app/router/routercommon/common.proto) Protobuf 文件放在工作目录中。mosdns 直接读取本地文件，无需预先导出文本。分组和属性取决于数据源。下面的示例使用 [Loyalsoldier/v2ray-rules-dat](https://github.com/Loyalsoldier/v2ray-rules-dat/releases) 的 `geosite.dat` 和 `geoip.dat`。

## 本地验证

将以下内容保存为 `geo.yaml`。示例只在本机监听，使用固定的测试地址，便于在没有上游 DNS 的情况下验证匹配结果。

```yaml
api:
  http: "127.0.0.1:9091"
plugins:
  - tag: sites
    type: domain_set
    args:
      geosite:
        - file: geosite.dat
          tags: [cn, "google@cn"]
      manual_reload: true
  - tag: networks
    type: ip_set
    args:
      geoip:
        - file: geoip.dat
          tags: [cn, private]
      auto_reload: true
      reload_interval: 60
  - tag: main
    type: sequence
    args:
      - matches:
          - client_ip $networks
          - qname $sites
        exec: black_hole 192.0.2.1
      - matches: has_resp
        exec: accept
      - exec: black_hole 192.0.2.2
  - type: udp_server
    args:
      listen: "127.0.0.1:5353"
      entry: main
```

在工作目录执行 `mosdns config check -c geo.yaml`，通过后运行 `mosdns start -c geo.yaml`。从本机查询 A 记录，若数据集将回环地址列入 `private` 并收录相应域名，`dig @127.0.0.1 -p 5353 google.cn +short` 会得到 `192.0.2.1`，查询 `example.invalid` 会得到 `192.0.2.2`。也可在收到上游响应后使用 `resp_ip $networks` 匹配应答地址。

## 选择规则

- 每个来源都要指定 `file` 和非空的 `tags`。路径相对于进程工作目录。多个来源、多个标签和原有的 `files`、`sets`、`exps` 或 `ips` 取并集。`files` 仍按文本读取。
- 分组名和属性名忽略大小写。`geolocation-!cn` 是完整分组名，感叹号属于名称。建议将同一个文件的多个标签写在同一个 `tags` 列表里，避免重复扫描。
- GeoSite 支持关键词、正则、根域名及其子域名、完整域名四种规则，沿用 mosdns 匹配器。`google@cn` 只选带有 `cn` 属性的规则，`google@!cn` 只选不带该属性的规则。`group@a@!b` 要求同时满足两项条件，只判断属性键是否存在。
- GeoIP 支持 IPv4 和 IPv6 CIDR。只接受分组名，不支持属性过滤或数据中设置了 `inverse_match=true` 的分组。需要取反时可在序列中使用 `"!resp_ip $networks"`。

## 更新数据

mosdns 不自动下载数据。建议在同一文件系统中准备临时文件、校验来源和校验和，再通过重命名替换原文件。加载时逐组读取，只为选中的规则建立索引。找不到分组、任一标签筛选结果为空、文件截断或选中的规则无法解析时，启动和配置检查都会报错。

[热重载](rule-reload.md) 按单个集合生效。示例中 IP 集合每 60 秒检查一次文件变化，域名集合可通过 `curl -i -X POST http://127.0.0.1:9091/plugins/sites/reload` 手动重载。失败时保留内存中的上一版规则，错误详情见日志。重启后仍需要有效文件。

## 测量加载开销

在仓库根目录运行以下基准测试，将目录设为上述两个数据文件所在的绝对路径。基准使用示例中的分组，每轮都重新打开文件、解析规则并构建可查询的索引。`Both` 依次加载两个集合，不包含启动进程和解析 YAML 的时间。操作系统可能已缓存文件内容。

```sh
CGO_ENABLED=0 MOSDNS_GEODATA_DIR=/etc/mosdns go test ./plugin/data_provider \
  -run '^$' -bench '^BenchmarkGeodata$' -benchmem -count=5
```

`config check` 会检查文件中各分组的外层长度，校验选中的规则和正则表达式，跳过查询索引的构建。未选分组的内部规则不会逐条校验。部署前请另外验证下载文件的校验和。

## 测量 CN 域名查询

在 `geosite.dat` 所在目录准备 `hit.txt` 和 `miss.txt`，每行写一个域名，分别存放会命中和不会命中该文件 `cn` 分组的样本。建议各取 4096 个不同的小写域名，保留 DNS 查询名末尾的点。对比两个版本时使用完全相同的规则文件和样本。

```sh
CGO_ENABLED=0 MOSDNS_GEODATA_DIR=/etc/mosdns go test ./plugin/data_provider \
  -run '^$' -bench '^BenchmarkGeoSiteQuery$' -benchmem -count=5
```

基准先校验样本分类，再循环调用完整的 `qname $sites` 匹配器。计时不包含加载规则、创建请求、网络往返和上游解析。比较多轮 `ns/op` 的中位数及 `B/op`、`allocs/op`。混合大小写域名转换为小写时仍可能分配内存，正则候选和较深的子域名也会影响耗时。
