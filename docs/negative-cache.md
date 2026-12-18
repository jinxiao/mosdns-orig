# 分别设置 NXDOMAIN 和 SERVFAIL 的缓存时间

在 `cache` 插件的 `args` 中按秒设置。以下配置把不存在的域名缓存 60 秒，临时服务器故障缓存 10 秒。

```yaml
plugins:
  - tag: local_cache
    type: cache
    args:
      size: 1024
      nxdomain_ttl: 60
      servfail_ttl: 10
  - tag: resolve
    type: sequence
    args:
      - exec: $local_cache
      - matches: has_resp
        exec: accept
      - exec: forward 192.0.2.53
```

把示例上游替换为实际 DNS 地址，并将监听插件的 `entry` 指向 `resolve`。缓存命中后用 `has_resp` 和 `accept` 结束处理，避免再次转发。

| 选项 | 未设置 | 取值范围 |
| --- | --- | --- |
| `nxdomain_ttl` | 30 秒 | 0 至 2147483647 秒 |
| `servfail_ttl` | 5 秒 | 0 至 300 秒 |

设为 0 仅关闭对应类型的缓存。这些值控制本地保留时间，不会改写发给客户端的 SOA。负缓存过期后重新查询，不受 `lazy_cache_ttl` 延长。上游未应答时产生的超时错误不会作为 DNS 应答写入缓存。

恢复缓存文件时，新配置可以缩短保留期限，不能延长已有记录。删除自定义设置后，带写入时间的记录也会按默认 TTL 限制有效期。v3 文件中的记录缺少写入时间时，显式配置了对应 TTL 的负缓存会被跳过。

## 缓存隔离和升级

缓存按域名、查询类型和类别、RD、AD、CD、DO 分开保存。需要按客户端子网解析时，请把 `ecs_handler` 放在 `cache` 前面，确保查询缓存时已经确定发给上游的 ECS。以下顺序适用于已经定义了对应标签的插件。

```yaml
- exec: $ecs_handler
- exec: $local_cache
- matches: has_resp
  exec: accept
- exec: $resolver
```

携带 ECS 的查询按地址族、源前缀长度和掩码后的网络地址精确匹配。即使上游声明更广的响应范围，也不会把同一条应答扩大到其他源网段。未携带 ECS 的查询单独缓存。若在查询缓存之后才添加或更改 ECS，结果不会写入原来的缓存分区。不同策略共用同一缓存时，应在查询缓存前完成分流。

**首次升级后缓存会重新填充。** 旧版 v2 文件缺少完整分区信息，无法安全迁移。配置了旧转储文件时，启动会记录加载错误并使用空缓存。新转储使用 v3，回退旧版前如需保留旧缓存，请先备份文件。

转储时会在目标文件所在目录创建临时文件，写入并关闭成功后再替换原文件。请确保运行用户对该目录有写入权限。新文件权限为 `0600`。
