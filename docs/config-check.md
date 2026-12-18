# 部署前检查配置

在与服务相同的工作目录下运行以下命令。相对路径（包括 `include` 和规则文件）均从工作目录开始解析。使用 `mosdns start -d /etc/mosdns` 的部署可以先执行 `cd /etc/mosdns`。

```sh
mosdns config check -c config.yaml
```

成功时输出 `configuration OK` 并返回 0。失败时命令返回非零，打印遇到的第一个错误。插件和规则的序号均从 0 开始。可在 CI 或部署脚本中用退出码决定是否继续。省略 `-c` 时与 `start` 一样在当前目录查找名为 `config` 的配置文件。

以下配置可用于本地测试。将 `entry` 改为不存在的标签后再检查，错误中会出现 `config.yaml` 和 `#1 dns`。

```yaml
plugins:
  - tag: main
    type: sequence
    args:
      - exec: black_hole 192.0.2.1
  - tag: dns
    type: udp_server
    args:
      listen: "127.0.0.1:5353"
      entry: main
```

## 检查范围

- 使用启动时的配置解析器，按声明顺序递归处理 `include`，再检查当前文件的插件。检查插件类型、重复标签、参数字段和类型、主配置的[日志级别、轮转、缓冲和采样参数](logging.md)。
- 检查顺序依赖。插件只能引用已加载的标签。覆盖 `sequence` 的匹配器、动作、`jump`、`goto`、`fallback` 的主备执行器、服务器入口、集合嵌套和 `forward` 的上游标签。
- 用原有规则解析器读取 `domain_set`、`ip_set`、`hosts`、`redirect`、`arbitrary` 及内联匹配器引用的文件。
- 检查常用内联动作的参数、上游地址格式、HTTP 路由格式及冲突、服务器监听地址的基本格式和配置的 TLS 证书与私钥能否加载。

## 离线检查的限制

命令不监听端口、不解析上游域名、不发送 DNS 查询、不打开运行日志或缓存转储文件。可以在已有实例运行时执行。它不会测试端口是否空闲、上游是否可用、证书是否受信任、运行目录是否可写或内核集合是否存在。部分动作只检查注册状态，运行时权限和查询结果仍需通过启动及实际查询验证。
