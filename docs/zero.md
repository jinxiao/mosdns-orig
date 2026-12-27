# ZeroLang 与 DNS 报文编解码

默认配置即可使用。Linux amd64 构建会把 [ZeroLang 源文件](../internal/dnswire/zero/qname.hex)生成的指令静态链接到 mosdns。服务启动和运行期间无需安装 ZeroLang，也不会为查询启动子进程。其他架构、竞态检测和 `-tags=purego` 构建采用相同语义的 Go 函数。

## 适用范围

- 打包单问题报文时，ZeroLang 扫描最长 64 字节的域名字符串，返回点号位置位图。Go 检查尾点、首点、连续点并写入长度字节。遇到反斜杠就交给 miekg/dns 处理转义。较长的名字用 `dns.PackDomainName` 编码。
- 报文可以包含一条与问题同名的 A 或 AAAA 记录，以及一个不带选项的 OPT。重复名称开启压缩时直接引用 DNS 报文起点后的第 12 字节，TCP 长度前缀不计入偏移。按最终大小向缓冲池申请一次。
- 解码由 Go 完成。仅处理普通未压缩问题名，回答若存在，必须是指向问题名的压缩 A 或 AAAA。名字和地址独立于网络读缓冲区。复杂记录、ECS、其他压缩布局及无法确认的输入回退到原解析器。上游 ID、问题和各段计数校验保留。

## 验证与复测

使用仓库要求的最新稳定版 Go。只在更新 ZeroLang 源码时需要 Linux x86-64 的 zero 工具（已验证 0.18.2）。生成器先执行 lint 和完整的叶函数验证，再以 `zero pack` 输出生成 Go 汇编包含文件。提交时请同时包含源文件和生成结果。

```sh
export CGO_ENABLED=0
go generate ./internal/dnswire
git diff --exit-code -- internal/dnswire/qname.h
go test ./...
go test -tags=purego ./internal/dnswire ./pkg/pool
go test ./internal/dnswire -fuzz '^FuzzDNSWire$' -fuzztime=45s
go test -run '^$' -bench '^BenchmarkDNS$' -benchmem -cpu=1 -count=6 -benchtime=150ms ./internal/dnswire
```

`Decode` 和 `Encode` 分别测量解析和打包。`Handle` 包含解码、入口处理器、black_hole 本地应答、UDP 截断检查、打包和归还缓冲区。它不含网络调度和上游延迟。用 `-tags=purego` 可对比位图扫描的可移植实现。要在原版复测，请复制 benchmark_test.go，将 dnswire.Unpack(wire) 改为先创建 dns.Msg 再调用其 Unpack 方法，并移除 dnswire 导入。

## 本次测量

基线为 `0b7c332`，Linux amd64，AMD EPYC 9V74，Go 1.27.5，CGO 关闭。固定一个逻辑 CPU，原版、新版、纯 Go 新版交替运行六轮，取每项耗时中位数。输入为 `www.Example.org.` 的 A 查询，压缩响应含一个地址，EDNS 使用空选项列表并设置 DO 位。

| 场景 | 原版 ns/op | 新版 ns/op | 耗时降幅 | 分配次数变化 |
|---|---:|---:|---:|---:|
| 查询解码 | 208.7 | 116.0 | 44.4% | 3 → 2 |
| 查询打包 | 122.7 | 46.2 | 62.4% | 0 → 0 |
| 压缩响应解码 | 447.6 | 164.1 | 63.3% | 8 → 3 |
| 压缩响应打包 | 433.1 | 59.0 | 86.4% | 2 → 0 |
| EDNS 压缩响应解码 | 607.3 | 218.0 | 64.1% | 11 → 3 |
| EDNS 压缩响应打包 | 468.3 | 62.5 | 86.6% | 2 → 0 |
| 本地应答处理 | 1841.5 | 1437.0 | 22.0% | 15 → 14 |
| EDNS 本地应答处理 | 2148.0 | 1536.0 | 28.5% | 19 → 15 |

表中是整套改动的收益。另测新版的纯 Go 构建，四种打包场景下 ZeroLang 版本的耗时变化从降低 13.3% 到增加 6.8%，差异仅数纳秒。减少中间缓冲区、压缩映射和对象分配是两种构建共享的优化。固定输入的进程内数据不能直接外推为生产 QPS 或公网查询延迟。
