# mosdns-rust 实验性 DNS 核心

本仓库在 Linux 上提供独立的 Rust 可执行程序。原有 Go CLI、插件和构建方法保持可用。要用 Rust，请显式运行 `mosdns-rust`。以下命令从仓库根目录执行，使用 stable Rust、C 编译器和系统链接器，TLS 集成测试还需要 openssl。

```sh
cargo build --release --locked --manifest-path rust/Cargo.toml
bin="$PWD/rust/target/release/mosdns-rust"
"$bin" config check -c rust/examples/core.yaml
MOSDNS_WORKERS=2 "$bin" start -c rust/examples/core.yaml
```

在另一终端用 `dig @127.0.0.1 -p 5353 local.test A` 检查本地应答。示例把其他域名发给回环地址的 5301 和 5302 端口，部署前需换成自己的上游。示例配置可同时用于原版 Go 和 Rust。

## 在 Linux x86-64 构建容器和 OpenWrt 安装包

在仓库根目录运行。需要稳定版 Rust、musl-tools、binutils 和 Docker。构建脚本在本地编译静态程序，只将可执行文件复制到 Alpine 容器中。第二个参数是构建版本，省略时为 `dev/unknown`。第三个参数默认是 `amd64`，也可传 `arm64`，交叉编译环境见 [ARM64 构建说明](../docs/openwrt.md#交叉构建-arm64)。

```sh
rustup target add x86_64-unknown-linux-musl
scripts/rust/build-image.sh mosdns-rust:local v0.0.0-rc.1
docker run --rm mosdns-rust:local version
docker run --rm -v "$PWD/rust/examples:/etc/mosdns:ro" mosdns-rust:local config check -c core.yaml
```

镜像默认运行 `mosdns start -c config.yaml`，工作目录为 `/etc/mosdns`。请挂载包含配置的目录。要从宿主机访问容器，请按配置选择容器内的监听地址并映射对应的 UDP 或 TCP 端口。使用文件缓存或文件日志时需要额外挂载可写路径。

[OpenWrt 构建说明](../docs/openwrt.md#rust-测试包)介绍 IPK 和 APK 的生成和安装。运行 `scripts/rust/test-packages.sh` 可测试两种包的安装、容器启动及本地 DNS 查询，另需 GNU tar。现有 Go 容器和发布脚本的默认行为不变。

## 原生兼容范围

[兼容性验证记录](PARITY.md)列出 Go 插件入口清单、差分测试范围、性能数据和未验证项。

CAA 值默认按收到的字节返回。需要复现 Go 对含反斜线的值再次解码的行为时，可在启动前显式设置 `MOSDNS_GO_CAA=1`。这会改变证书签发策略文本，例如把字面量 `\097` 转成 `a`。用于证书授权判断时请保留默认设置。

启用后，客户端应答中三个记录区的普通 CAA 值都可能被转换，包括混合类型、重定向、带 DO 或其他 EDNS 选项的应答。UDP 先按转换前的长度决定保留哪些记录。应答带 AD 或含 SIG、RRSIG、TKEY、TSIG 时仍保留原文，即使相关记录超出 UDP 长度限制。内存缓存和 Rust 导出的缓存文件都保留上游 CAA 值，重启后按当前设置决定是否转换。本地 arbitrary 文本已在加载时解码，内存中按记录保留来源标记，同组 RFC 3597 数据仍按上游应答处理。缓存文件不保存此标记，重新加载后按上游应答处理。

无论是否启用 CAA 兼容处理，上游 CAA 值和 URI 目标的打包上限都是 1,025 字节，按解码前的字节数判断。UDP 截断后仍保留超限记录时，服务记录错误并丢弃应答。包含这类记录的缓存无法导出。

上游 URI 目标含反斜线时，符合条件的应答在发给客户端和写入缓存文件时分别解码一层转义。重新加载缓存文件后可能再次解码。适用条件及空记录的处理范围见[对照说明](PARITY.md#caauri-与空应答记录)。

| 配置 | 支持范围 |
|---|---|
| CLI | `start`、`config check` 支持 `-c` 和 `--config`，按 Go 的文件名顺序查找配置，支持 JSON、TOML、YAML 和 dotenv。支持 `version`、`config gen`、`config conv`。 |
| 顶层 | `include`、`plugins`、`log` 与管理 API。 |
| log | 支持 level、file、format（pretty、console 或 json）、production、rotation、buffer、sampling。文件权限、备份保留、异步写入和告警采样参数见[日志配置](../docs/logging.md)。启动就绪提示另写标准错误。 |
| udp_server | 多监听器，entry 引用已定义的可执行插件，listen 支持 IP 和端口、`:端口` 双栈以及默认 127.0.0.1:53。 |
| http_server | 支持 GET 和 POST，entries 中的 path 与 exec 绑定，默认 HTTP/1.1，配置 cert、key 时支持 HTTPS 和 HTTP/2。支持 src_ip_header。idle_timeout 省略或为零时采用 1 秒读取超时，负值关闭空闲连接超时。HTTP/1.1 首个请求仍有 1 秒读取期限。复用连接时，收到下一请求的前 4 个字节后开始计算新的 1 秒读取期限。 |
| quic_server | DoQ 使用 TLS 1.3 和 doq ALPN，配置 entry、listen、cert、key 和 idle_timeout（默认 30 秒）。 |
| tcp_server | 与 UDP 共用规则和缓存，可用同一端口。支持 idle_timeout（秒，默认 10）和 cert、key（PEM，须同时指定，启用 DoT）。每个监听器最多 4096 条连接，每条连接最多 32 个并行转发。 |
| sequence | 按顺序执行，支持引用此前定义的 `$tag`、内联 cache、forward、black_hole、reject（0–4095）、accept、return、jump、goto、mark、drop_resp、ttl、sleep。matches 可用字符串或列表，支持 !、_true、_false、has_resp、has_wanted_ans、env、random、mark、数字 qtype、qclass、rcode 以及 qname、cname、client_ip、resp_ip、ptr_ip、string_exp。 |
| query_summary、debug_print、query_trace | 在 sequence 中使用。摘要记录下游结束时的结果与耗时，debug_print 输出当前 DNS 报文，二者可追加自定义标题。query_trace 为匹配的查询记录规则、缓存、主备分支、上游选择与最终结果。见[查询追踪](../docs/query-trace.md)。 |
| metrics_collector | 在 sequence 内联使用，例如 `exec: metrics_collector incoming`。每个采集器的名称必须非空且全局唯一。 |
| forward_edns0opt | 在 sequence 内联使用，例如 `forward_edns0opt 3 15`。仅传递列表中的客户端和上游 EDNS 选项，保留顺序和重复项。 |
| ecs_handler | 支持 forward、preset、send，按此顺序选择客户端 ECS、指定地址或客户端地址，默认 mask4 为 24、mask6 为 48。仅转发客户端 ECS 时回显上游作用域。兼容内联 `ecs 192.0.2.1`。 |
| prefer_ipv4、prefer_ipv6 | 在 sequence 中内联使用。另一地址族的查询会同时检查首选类型，发现首选记录则返回带 SOA 的空应答。原查询完成后最多再等 500 毫秒。每条规则独立缓存命中的域名 1 小时，最多 65536 条，与 fallback 共用分支数量和超时限制。 |
| fallback | primary 和 secondary 引用此前定义的可执行插件。主分支无应答、执行失败或超过 threshold（毫秒，默认 500）时可使用备用结果。always_standby 为 true 时立即启动备用分支，仍优先等待主分支。每个查询最多启动 256 个分支，进程最多同时运行 4096 个分支，均受原查询的 5 秒期限限制。 |
| redirect | rules 与 files 使用和 hosts 相同的匹配语法，例如 `args: {rules: ["domain:old.test new.test"]}`。后续规则使用新域名，返回时还原原问题并在答案开头插入 TTL 为 1 秒的 CNAME。嵌套改名最多 32 层，保留的每份原始查询按 8 KiB 向上取整，总计最多 256 KiB。包含反斜杠转义的目标名在规则匹配中保留原文本，跳过这些改名结果的缓存写入。 |
| reverse_lookup | 在解析动作前调用，最多保存 size 条地址到域名的映射（默认 65536）。ttl 默认 7200 秒，也限制返回的 A 和 AAAA 记录的最大 TTL。启用 handle_ptr 时可用已保存的域名回答 PTR，TTL 为 5 秒。管理接口为 `GET /plugins/标签/?ip=192.0.2.1`。找到映射时返回域名，未找到时返回 HTTP 200 和空正文。参数缺失或地址无效时返回 400 和纯文本诊断。 |
| rate_limiter | 命名匹配器，默认每个客户端网段 qps 为 20，burst 为 40，mask4 为 32，mask6 为 48。qps 非正时使用默认值，NaN 和正无穷大会报错。可用 `matches: "!$limit"` 匹配超额查询，配合 `exec: reject 5` 拒绝。不同协议和工作线程共享同一插件的限额。 |
| arbitrary | 从 rules 和 files 加载 DNS 区域记录，按完整域名、类型和类别查找。注意 AMTRELAY 沿用 Go 的打包行为，发现标志为 1 时本地应答省略网关，普通文本配置中的网关仍可在调试日志中看到。支持 $ORIGIN、$TTL、$GENERATE 和多行记录。每个输入的 $GENERATE 展开上限为 64 MiB，逐行按原始展开文本和转换后文本中的较大值计费。默认 TTL 为 3600，不加载 $INCLUDE。可直接使用 SPF、URI、EUI48、APL 等[记录文本](PARITY.md#arbitrary-区域记录)。示例为 `args: {rules: ["local.test. 60 IN A 192.0.2.1"]}`。 |
| hosts | entries 和 files，默认完整匹配，可用 full:、domain:、regexp: 和 keyword:。地址记录 TTL 为 10 秒。已配置的主机缺少请求的地址族时，返回带 SOA 的空应答。 |
| sleep | 可用 duration 配置毫秒数，或在序列中使用 sleep 50 和 $_sleep_500ms。 |
| string_exp | 支持 $环境变量、server_name 和 url_path。可用 zl、eq、prefix、suffix、contains、regexp。DoT 提供 TLS SNI，UDP 和普通 TCP 的 server_name 为空。 |
| domain_set | exps、files、sets、geosite。匹配普通 ASCII 域名、domain:、full:、keyword: 和 regexp:。正则在加载时转换 Go 的 `\Q…\E` 字面量、八进制转义、字符范围、ASCII 字符类和分组标志，并检查计数重复上限。规则只用匹配结果，因此允许 Go 的数字和重复捕获名。后缀规则与 Go 一样按文本中的点分段，包含单个 DNS 标签内经转义的点。例如两个标签 `a.example`、`test` 也能命中 `domain:example.test`。限定单个主机时请使用 `full:` 精确匹配。 |
| ipset、nftset | Linux 内联动作，例如 `ipset dns4,inet,24[,refresh\|300] dns6,inet6,48[,timeout=600]` 或 `nftset inet,filter,dns4,ipv4_addr,24[,refresh\|300]`。仅把当前应答区匹配的地址写入已有集合，支持可选刷新已有元素超时。需要对应的网络管理权限。 |
| ip_set | ips、files、sets、geoip，支持 IPv4 和 IPv6 单地址与 CIDR。 |
| cache | size、lazy_cache_ttl、nxdomain_ttl、servfail_ttl、dump_file、dump_interval。命中后用 has_resp 和 accept 提前结束。 |
| forward | udp://、tcp://、tls://、https://、doq://、quic:// 和 h3://，upstreams 下的 addr、tag、dial_addr、enable_pipeline、enable_http3 和 idle_timeout（秒），strategy、concurrent、timeout_ms、retries、health_check。默认 race 每轮一个，显式并发上限 3，round_robin 每轮一个。UDP 收到有效 TC 应答时向同一上游改用 TCP。 |

Linux 集合写入直接使用 netfilter netlink，无需调用外部命令，非 Linux 平台在配置解析阶段显式报错拒绝。支持的集合类型：`ipset` 支持 `inet`/`inet6` 族的 `hash:ip` 与 `hash:net`（有无 `timeout` 均可）；`nftset` 支持 `ip`/`ip6`/`inet` 表中键类型为 `ipv4_addr`/`ipv6_addr` 的普通集合与 `interval` 集合（有无 `timeout` 均可），显式拒绝匿名集合、只读 `constant` 集合和拼接键 `concat` 集合。掩码为 0 时，ipset 的 IPv4、IPv6 默认前缀分别是 24 和 32，nftset 分别是 24 和 48。ipset 的空集合名会禁用对应地址族，越界掩码会省略 CIDR 属性，hash:net 集合会写入单个地址。超过 32 字节的 ipset 名称在实际写入时出错。nftset 仍拒绝越界掩码。同一应答内的重复地址和重复前缀会在提交内核前自动去重。

重复写入与超时刷新行为：内核返回“元素已存在”（`ipset` 的 `-IPSET_ERR_EXIST`/`-EEXIST` 与 `nftset` 的 `-EEXIST`）被视为幂等成功，不会在 `ipset` 输出误报警告，也不会导致 `nftset` 应答变成 `SERVFAIL`。实际写入失败（如集合不存在 `-ENOENT`、权限不足 `-EPERM`、参数错误等）保持明确区分：`ipset` 在进程首次收到真实内核拒绝时输出警告并沿用 Go 行为继续 DNS 流程，发送失败、回执异常或 `nftset` 真实内核失败仍返回 `SERVFAIL`。如需在重复命中时刷新已有元素的过期时间，可在规则末尾追加第 4 段（`ipset`）或第 6 段（`nftset`）：`refresh` 使用集合默认超时刷新；`<秒数>` 或 `timeout=<秒数>` 按指定正整数秒刷新；`no_refresh` 或省略则保持默认仅插入不刷新。`ipset` 刷新使用 `IPSET_FLAG_EXIST`，若目标集合未开启 `timeout` 且返回 `-IPSET_ERR_TIMEOUT` 会自动回退为无超时写入；`nftset` 通过 `NFT_GETSET` 读取 `NFT_SET_TIMEOUT` 标志，仅在带超时的集合上发送元素超时并刷新（优先单事务 `DESTROYSETELEM` + `NEWSETELEM`，旧内核自动回退到逐条 `DELSETELEM` + `NEWSETELEM`），无超时集合自动忽略超时与刷新选项保持兼容。需要权限的真实内核集合测试隔离在独立的网络命名空间脚本 `rust/tests/netfilter_refresh.py` 与 `rust/tests/testdata/netfilter` 中运行。

摘要、调试和追踪使用 info 级别。调试输出采用分节的 DNS 报文文本，包含当时的查询、已有应答和显式透传的 EDNS 选项。可能包含客户端子网和 COOKIE，请限制使用范围及日志访问权限。调试时看到的是当前规则处的 RA 标志，入口在最终应答里统一设置 RA。追踪会记录域名、可用的客户端 IP、规则动作名、标签、编号和处理结果，不包含规则参数或上游 URL。为保留每次上游选择，已开启追踪的查询独立转发。没有查询日志规则的入口不会为普通同步本地应答分配日志上下文。

大于 15 的响应码需要 EDNS 支持。若客户端未提供 OPT，和 Go 一样，UDP 不回包，TCP 关闭连接，DoH 返回 HTTP 500。

客户端请求只读取 DNS 头声明的区段，记录结束后的多余字节不会转发。已声明但未传完整的记录仍会被拒绝。原生入口处理单问题报文，问题名使用未压缩标签，应答区和权威区须为空，可带一个 EDNS0 OPT。也可改带一条可解码的普通附加记录，转发时保留该记录并追加 OPT。私有类型 65280 至 65534 的数据按原字节保留，重定向时只展开属主名中的压缩指针。带普通附加记录或非 QUERY 操作码的请求跳过缓存、双栈选择、反查和内核集合写入。按原版基础路径重建 OPT，保留 DO，向上游声明 1200 字节，默认过滤客户端选项，可用 forward_edns0opt 或 ecs_handler 显式传递。UDP 超出客户端限制时返回带问题的 TC 应答，TCP 回复按 16 位帧长限制，不受 EDNS 声明的 UDP 长度影响。支持的语法不代表所有报文编码和日志行为逐字节一致。

在 `examples/core.yaml` 的 plugins 列表末尾追加以下内容即可支持客户端 TCP 重试。首帧和可选的 TLS 握手共用最多 2 秒，后续空闲超时不打断等待中的转发。需要 DoT 时另配监听端口，并提供证书和私钥。

```yaml
  - type: tcp_server
    args:
      entry: resolve
      listen: "127.0.0.1:5353"
      idle_timeout: 10
```

`jump child` 在 child 结束或执行 `return` 时继续原序列。执行 `accept` 或 `reject` 会同时结束跳转来源的后续处理。`goto child` 不保留返回位置。`$child` 是独立调用，子序列在返回前写入自己的缓存。TTL 动作接受固定值（如 `ttl 60`）和范围（如 `ttl 30-300`），保留 OPT 中的 EDNS 标志。

指令与参数间用普通空格分隔，例如 `jump local rules` 跳转到标签为 `local rules` 的序列。命名插件引用只有 forward 会读取额外参数并选择上游，其他插件忽略额外参数。

序列中的 `qtype`、`qclass` 和 `rcode` 接受以空白分隔的十进制整数，范围与 Go 平台的 int 一致。例如 `qtype -1 +1 28 65537` 只匹配 A 和 AAAA，超出 DNS 字段范围的值不会参与匹配。`mark`、`ttl` 和 `forward_edns0opt` 使用无符号十进制，不接受前导正负号。`random` 还接受 Go 的十六进制浮点写法，例如 `random 0x1p-1` 表示一半概率。

可以在 `qname`、`cname`、`client_ip`、`resp_ip` 和 `ptr_ip` 后混合使用内联规则、`$集合标签` 和 `&文本文件`。本地 GeoSite 和 GeoIP 数据源的 `file`、`tags` 及 GeoSite 属性选择见[分组文档](../docs/geodata.md)。请在启动目录下检查相对路径。示例见 [sets.yaml](examples/sets.yaml)。

执行 `config check` 时仍会解码选中的 GeoSite 和 GeoIP 分组、检查属性与地址前缀，并编译匹配到的正则。这个阶段跳过 Geo 数据的域名、关键词与网络查询索引。启动或重载时会完整构建索引。用 `python3 tests/compare_geo.py ./baseline ./target/release/mosdns-rust` 可比较两个版本的离线检查时间。默认各生成 25 万条域名与地址规则，每个程序预热一次，交替测量 9 轮，输出端到端耗时中位数。

### 配置文件和工作目录

`mosdns-rust config gen config.yaml` 写入与 Go 相同的模板，会覆盖目标文件。`mosdns-rust config conv -i config.yaml -o config.toml` 可在 YAML、JSON 和 TOML 之间转换，目标文件须不存在。转换不展开 include，不保留注释。输出 YAML 时按键名中的数字排序，使用四列缩进。多行文本若无法安全地按原缩进读回，则用双引号和转义符保存。离线 config check 和 Go 一样校验日志和插件，不启动监听器。api.http 地址格式有误时，Rust 会在标准错误输出警告，退出码仍由配置解码、日志和插件检查决定。start 会在绑定端口前拒绝该地址。启动时支持只启用管理 API。如果没有配置 DNS 和管理端口，start 仍会用一个工作线程运行后台任务，直到收到停止信号。只想检查配置时请用 config check。

非有限数转 JSON、含 null 的列表转 TOML 或选择缺少编码器的格式时，命令会报错，可能留下新建的空文件。再次转换请换用不存在的目标路径。

配置文件扩展名区分大小写，读取时支持 `.json`、`.toml`、`.yaml`、`.yml`、`.dotenv`、`.env`。仅由点号和格式名组成的文件也可读取。生成模板时，无扩展名或名为 `.env` 等只有一个前导点的目标按 YAML 写入。格式转换要求独立的目标扩展名，例如 `local.env`。旧版 Rust 接受的无扩展名 YAML 配置需要改名为 `config.yaml` 或其他带 YAML 扩展名的文件。

自动发现按以下顺序检查 `config` 文件的扩展名，找到首个文件后停止。顺序为 json、toml、yaml、yml、properties、props、prop、hcl、tfvars、dotenv、env、ini。Go 的 Viper 列出但没有解码器的 properties、props、prop、hcl、tfvars 和 ini 会导致加载失败。配置检查、启动和 include 使用相同的输入文件名规则。

`include` 为一个空字符串时不加载其他文件。列表中的空字符串和 `null` 则会在进程工作目录自动查找默认配置。逗号分隔的字符串中，空分段也会触发查找。例如 `include: 'rules.yaml,'` 先加载 rules.yaml，再加载默认配置。若默认配置因此循环引用自身，加载会在超过八层时失败。

YAML 支持 UTF-8 和带字节序标记（BOM）的 UTF-16 LE、UTF-16 BE。UTF-16 文件须包含完整的编码单元和代理对。请勿重复写入 BOM，为兼容 Go，读取这种文件时可能丢失后续键名的首字符。建议先修复原文件的编码再加载或转换。JSON 和 TOML 文件请使用不带 BOM 的 UTF-8。

`config conv -i config.yaml -o config.toml` 按键名排序，同一层的普通键写在子表之前。插件列表写成表数组，混合列表内的映射写成内联表。字符串优先用单引号，包含单引号或控制字符时改用双引号并转义。日期时间与同内容的字符串区分输出。TOML 不支持列表中的 null 或超出有符号 64 位范围的整数。

JSON 读取时，解码后完全同名的字段保留最后一个值。孤立的 UTF-16 代理码位和无效 UTF-8 字节会替换为 `�`。

配置键忽略大小写。列表以外可混用点分路径和嵌套映射。例如 YAML 的 `log.level: info` 与 `log: {level: info}` 等效。插件列表内的键按字段名处理，不能把 args 和 size 合写为 args.size。同一字段同时用点分和嵌套写法指定标量或列表时，优先取最长字面键对应的非 null 值。例如同时配置 `log.level: info` 和 `log: {level: warn}` 时取 `info`。仅大小写不同的同名键，值及类型相同才会合并，否则 Rust 拒绝加载。不要在 YAML 中重复书写完全相同的键。JSON 转 TOML 时数字按双精度浮点数处理，需要精确保留的长编号请使用字符串。

YAML 配置只读取每个文件中的首个文档。可以省略版本声明，显式声明时与 Go 一样只接受 `%YAML 1.1`。映射与列表按实际结构读取，标量类型标签只对标量生效。若用 `---` 分隔多个文档，后续文档的内容不会合并或执行，但整个文件仍须使用合法的 YAML 字符。需要组合多个文件时请使用 `include`。

YAML 中的日期和数字可以带有类型。例如 `2026-12-01` 会被当作日期，`012` 是八进制数 10，`08` 是数值 8。若 YAML 时间戳采用数值时区偏移且与本机当时的偏移一致，转换为 dotenv 时会显示本地时区缩写。明确写为 `Z` 时使用 UTC。配置转换和日志共享进程启动后首次使用的时区。设置 `TZ` 时建议用系统安装的 IANA 时区名，例如 `Asia/Shanghai`，找不到名称时使用 UTC。用作插件标签或需要保留原文时请加引号，例如 `tag: "2026-12-01"`。

YAML 支持用锚点复用配置。`<<: *base` 继承一个映射，显式字段优先。用 `<<: [*first, *second]` 合并多个映射时，前面的映射优先。同名嵌套字段按整个字段覆盖。若要将 `<<` 用作普通键，请加引号。示例中的两个 hosts 插件共用一组记录。

```yaml
plugins:
  - &base
    type: hosts
    tag: original
    args:
      entries: ["a.test 192.0.2.1"]
  - <<: *base
    tag: copy
```

也支持 `.env` 和 `.dotenv`。例如 `log.level=info` 和 `api.status=false` 使用点号分层。双引号或未加引号的值中，`$NAME` 和 `${NAME}` 优先引用进程环境，再查找文件中已定义的变量。双引号和未加引号的值用 `\$` 表示字面量美元符号，单引号保留原文。请只读取可信配置，环境变量可能包含敏感值。从 dotenv 转换时新建的文件仅属主可读写。输入和展开后的值分别限制为 16 MiB。带 BOM 的 UTF-8 或 UTF-16 文件在解析前将错误编码替换为 U+FFFD。解码后每个物理行通常最多 65,535 字节，不计换行符。多行引号内的续行也受此限制。仅当文件结尾仍有待解码字节时，无换行的最后一行可达 65,536 字节。键最多 64 层，所有赋值累计不超过 100,000 个路径片段。

变量名在展开时区分大小写。同一拼写重复赋值时取最后一次，之前已经展开的引用保持原值。展开后，只有值的字节相同，才能合并大小写不同的同名配置键。转换时保留点号之间的空键，例如 `a..b=x` 转为 dotenv 得到 `A__B=x`，转为 JSON 得到 `{"a":{"":{"b":"x"}}}`。启动和配置检查仍拒绝空路径段。

无 BOM 的 dotenv 文件按原始字节展开变量。转换到 env 或 dotenv 时保留这些字节。值包含非法 UTF-8 时，JSON 对每个非法字节输出一个 U+FFFD，TOML 按对应的 Unicode 码位表示该字节，YAML 用 `!!binary` 写入整段数据。启动和配置检查仍要求展开后的配置值是有效 UTF-8。

与 Go 的 Viper 一样，dotenv 输出把嵌套键用下划线连接并大写，把列表格式化为字符串。键名按 Go 的单字符规则转换，`ß` 保持原样，`ss` 转为 `SS`。先按扁平化后的小写键名排序，再逐行转为大写。例如 `i` 和 `ı` 会按顺序写成两行 `I`，重新加载时只保留最后一次赋值。如果 `a.b` 和 `a_b` 在大写转换前就变成同名键，输出值的字节相同时合并为一行，不同时 Rust 拒绝输出，Go 的取值可能随遍历顺序变化。从 JSON 转为 dotenv 时，数字按双精度浮点数格式化，过大的整数可能舍入。需精确保留的长编号请写成字符串。输出不带 Shell 转义，不应当作为命令脚本执行。`config gen config.env` 的插件列表无法直接重新载入，完整服务配置应使用 YAML、JSON 或 TOML。

`mosdns-rust start -d /etc/mosdns -c config.yaml --cpu 2` 先切换目录，再读配置。正数 --cpu 优先于 MOSDNS_WORKERS，表示 Rust 工作线程数量。配置内可用 `include: [sets.yaml, rules.yaml]`，先递归加载子文件里的插件，再按顺序加载本文件里的插件。也支持单个文件名或英文逗号分隔的字符串。最多嵌套 8 层，所有相对路径都以工作目录为基准。log 和 api 采用根配置的设置。

服务启动后会按 include 和插件顺序记录加载事件，TCP 监听事件含 `tls` 标志。配置链中出现 dotenv 文件时，启动日志省略子文件名、插件清单、监听器标签和抽象套接字名称。显式传入的主文件路径和工作目录仍可见。前台运行时，SIGINT 和 SIGTERM 均触发正常关闭，等待工作线程退出并保存配置了 dump_file 的缓存，最后写完缓冲日志。

### DoQ 入站与 QUIC 上游

在 `examples/core.yaml` 中加入以下监听器。证书和私钥需使用 PEM 格式。每个 DoQ 监听器由一个工作线程接收所有连接，最多同时处理 4096 个查询流。每个 QUIC 流只处理一个带长度前缀的 DNS 请求，首次等待及读取限时各 2 秒，不接受 0-RTT。

```yaml
  - type: quic_server
    args:
      entry: resolve
      listen: "127.0.0.1:8853"
      cert: server.pem
      key: server.key
```

上游使用 `doq://dns.example` 或 `quic://dns.example`。HTTP/3 使用 `h3://dns.example/dns-query`，也可以为 HTTPS 上游设置 `enable_http3: true`。DoQ 优先复用已有连接，流额度耗尽时每个拨号地址最多建立 4 条连接。HTTP/3 收到 GOAWAY 后会为尚未发送的新请求重建连接。

### DoH 入站

[http.yaml](examples/http.yaml) 在回环地址上提供明文 HTTP 服务。需要 HTTPS 时设置 cert 和 key。GET 需要 Accept 为 application/dns-message，dns 参数使用不带填充的 Base64URL。POST 需要 Content-Type 为 application/dns-message，正文是原始 DNS 报文。POST 只将前 65,535 字节交给 DNS 解析器，记录被截断时返回 400。path 可按 HTTP 方法、主机和路径匹配，例如 `POST resolver.test/dns/{name}`。以 / 或 `{rest...}` 结尾时匹配子树，`/dns/{$}` 只匹配 /dns/ 本身。有主机名的模式优先，其余模式选择更具体的一项。配置检查会拒绝重复或相互冲突的模式。只在受信任的代理之后设置 src_ip_header，并让代理覆盖客户端提交的同名请求头，否则客户端可伪造来源地址。

### 监听地址与动态端口

listen 可指定 IP、主机名或带作用域的 IPv6 地址，例如 `localhost:5353`、`[fe80::1%eth0]:5353`。配置检查不查询 DNS，启动时解析一次地址和服务名。使用 `127.0.0.1:0` 可让系统分配空闲端口，所有工作线程复用同一端口，实际地址记录在启动日志中。UDP 和 TCP 省略 listen 时默认监听 127.0.0.1:53。HTTP 和 DoQ 省略 listen 时使用通配地址和动态端口。系统支持 IPv4 映射时，`:端口` 和 `0.0.0.0:端口` 都会监听 IPv4 与 IPv6。只允许本机访问时应显式设置回环地址。

### Linux 抽象 Unix 套接字

将 tcp_server 或 http_server 的 listen 写为 `"@mosdns-local"` 可以在抽象命名空间监听，支持 TLS，进程退出后名称自动释放。每个抽象套接字只由一个工作线程监听。对端没有可用的客户端 IP，client_ip 不匹配。HTTP 可以使用 src_ip_header 提供地址。抽象套接字不受文件权限限制，同一网络命名空间的其他进程也可能访问它，只有能保证调用者可信时才使用来源地址头。

### 命令补全与系统服务

`start --cpu` 按 Go 的整数语法解析，支持十进制、二进制、八进制和十六进制。例如 `0x10` 表示 16，`010` 表示 8。正值优先于 `MOSDNS_WORKERS`，运行时最多 256 个工作线程。命令行布尔开关接受 `1`、`t`、`T`、`true`、`True`、`TRUE` 或对应的 `0`、`f`、`F`、`false`、`False`、`FALSE`。指定值时使用等号，例如 `--no-descriptions=1`。

`--help` 和 `-h` 也接受上述布尔值。`--help=false` 会正常执行命令，重复开关以最后一个值为准。和 Go 一样，可把带值的选项放到命令名前，例如 `mosdns-rust -c config.yaml config check`。需要值的选项会使用下一个参数，即使它以连字符开头。查看帮助时请直接运行 `mosdns-rust help config check`，不要把 `--help` 放在缺少文件名的 `-c` 后面。启动时请用 `-c` 指定配置文件，`start` 忽略额外的位置参数。

运行 `mosdns-rust version` 显示构建版本。未指定版本时与 Go 一样输出 `dev/unknown`。打包时可用以下命令写入版本，启动时设置环境变量不会改变结果。

```sh
MOSDNS_BUILD_VERSION="$(git describe --tags --long --always)" cargo build --release --locked
```

使用 `mosdns-rust help` 或 `mosdns-rust help service install` 查看命令。用 `mosdns-rust completion bash` 输出补全脚本，也支持 zsh、fish 和 powershell。可加 `--no-descriptions` 省略说明。这四种脚本均调用 PATH 中的同名程序动态获取候选，已填写的选项会从提示中移除。多个候选可显示说明，单个候选只插入名称。差分测试会在可用时调用 Bash 和 Zsh 检查语法，并通过 Bash、Fish 和 PowerShell（`pwsh`）验证实际补全结果。

如果将 Rust 二进制安装为 `mosdns`，请用 `mosdns completion bash` 等命令生成对应名称的脚本。其他自定义文件名默认按 `mosdns-rust` 生成。旧版 Go 生成的补全脚本仍可调用 `__complete` 和 `__completeNoDesc`。这两个入口只解析命令行，不执行子命令。旧脚本的候选说明可用 `MOSDNS_COMPLETION_DESCRIPTIONS=false` 关闭。

在 Linux 上执行 `mosdns-rust service install -d /etc/mosdns -c config.yaml` 创建并启用服务，默认工作目录为可执行文件所在目录。安装需要系统服务管理权限，只应使用受信任的程序、目录和配置。已有同名服务时请先核实来源。命令操作的服务名和 Go 版相同，不能覆盖发行包安装的脚本。用 `service start` 启动服务，另有 stop、restart、status。卸载前先停止服务，再用 `service uninstall` 禁用并移除由本程序安装的文件。

| 管理器 | 自动识别和安装行为 |
| --- | --- |
| systemd | 检查 /run/systemd/system，创建 mosdns.service 并调用 systemctl。 |
| OpenWrt procd | 检查 PID 1 和 rc.common，创建 /etc/init.d/mosdns 与 S50、K02 启停链接。标准输出和错误交给 logd。 |
| OpenRC | 检查 softlevel 和 openrc-run，创建 /etc/init.d/mosdns 并加入 default 运行级别。依赖 supervise-daemon。标准输出和错误分别写入 /var/log/mosdns.log 和 /var/log/mosdns.err，请自行管理日志轮转。 |

procd 和 OpenRC 不会自动替换现有启动链接。OpenRC 安装前也检查 conf.d 下的 mosdns 和 mosdns.* 文件。以上操作不修改 dnsmasq 或系统 DNS 设置。

### 测试 TCP 和 TLS 服务器

`mosdns-rust probe conn-reuse tcp://127.0.0.1:5353` 在同一连接上依次查询三次。把 conn-reuse 改为 pipeline 可连续发送两条 NS 查询，观察能否乱序应答。按顺序收到应答时无法判断服务器是否支持流水线。idle-timeout 会发送一次查询并继续按 DNS 帧读取，可能长时间运行。首次应答有效后，后续读帧或解码失败也会结束计时，因此日志中的关闭提示不一定代表对端主动关闭连接。三个命令均将进度和结果写入标准错误流，支持 `tls://` 和系统信任库。

### 加密上游和多地址拨号

DoT 和 DoQ 默认端口为 853，DoH 和 HTTP/3 默认端口为 443。DoH 用 GET，支持 HTTP/1.1、HTTP/2 和 HTTP/3，保留 URL 上已有的非 dns 参数。路径含空格或中文时会按 Go 的规则进行百分号编码。建议将路径完整编码后再写入配置，避免原有的 %2F 在重新编码时变为斜杠。加密上游根据 addr 校验证书，默认使用系统信任库，私有 CA 可以通过 SSL_CERT_FILE 指定。设置 SSL_CERT_FILE 或 SSL_CERT_DIR 会替换默认信任来源，若同时需要公共 CA，请提供合并的证书包。未配置 bootstrap 时，拨号目标为域名的上游使用系统解析器，请避免指向本服务造成递归。

forward 的 args 和单个 upstream 都支持 socks5（例如 `127.0.0.1:1080`）、so_mark 和 bind_to_device。非空的上游选项优先，正数标记覆盖全局标记。SOCKS5 使用无认证 CONNECT，请求代理解析目标域名，只用于 TCP、DoT 和基于 TCP 的 DoH。UDP 转 TCP 时仍然直连。Linux 在连接前设置套接字标记和网卡，权限不足或网卡不存在会导致该次拨号失败。

可在 forward 或单个上游指定 `bootstrap: 127.0.0.1:5301`，必须是数字 IP，默认端口为 53。加密上游拨号目标为域名时，向该地址发送 UDP 查询。bootstrap_version 默认为 0，与 4 一样查询 A，设置为 6 查询 AAAA。多个请求共用一次解析，按地址及其别名链的最短 TTL 刷新，最短间隔为 300 秒。刷新时继续使用旧地址，失败后间隔 2 秒可重试。IP 目标和经 SOCKS5 的拨号不触发引导解析。

离线检查只确认上游 URL 和拨号地址的语法，不能保证主机名可用于 TLS。对于 `bad..example` 这类含空标签的名称，其他规则仍可启动，Rust 在建立加密连接前拒绝使用该名称。使用 bootstrap 时，无法编码的域名在查询阶段报错，不回退到系统解析。请保持证书验证并检查实际查询结果。

上游 URL 支持 Unicode 域名和用百分号编码的 UTF-8 域名，例如 `https://bücher.test/dns-query`。Rust 通过 IDNA 转为 ASCII 域名，用于拨号、证书验证、SNI 和 HTTP Host。使用大写非 ASCII 字符时，Go 可能为 Host 使用不同的拼写。为保证两端一致，建议直接写入小写 Punycode 域名。状态页显示 URL 中解码后的主机名。

上游 URL 中的用户信息按最后一个 `@` 分隔，校验格式后丢弃。DoH 不会用它发送 HTTP 认证头，状态页不会展示这段内容。请勿把凭据写进上游 URL。单独指定的 `dial_addr` 仍只接受拨号地址。

IPv6 上游 URL 建议使用方括号，例如 `udp://[2001:db8::a]`。与 Go 一样，未加方括号且末段含非数字的写法会被拒绝。`h3://::1` 能通过离线检查，启动时会被 HTTPS 解析器拒绝，请使用 `h3://[::1]`。独立的 `dial_addr` 可直接写 IPv6 地址。DoH 查询参数中的空格请使用 `%20`。Rust 发送请求时会自动转义原始空格，Go 可能把空格直接写入请求行。

上游协议名不区分大小写。IPv6 地址需要指定接口时，URL 的 `addr` 使用百分号编码，例如 `udp://[fe80::1%25eth0]:53`。裸地址 `dial_addr` 直接写作 `[fe80::1%eth0]:53`。离线检查只验证格式，建立连接时再查找本机的接口索引。SOCKS5 地址字段无法携带本机接口名，因此配置检查会拒绝经代理拨号的带接口标识目标。

dial_addr 支持单个地址、逗号分隔的地址和 YAML 列表。多地址必须是 IP 或 IP:端口，每个请求轮换起始地址。错误或超时后用剩余预算尝试下一个地址。NXDOMAIN 等有效 DNS 应答不会触发换址。多地址省略端口时继承 addr 的端口，单地址省略端口或写 0 时使用协议默认端口，多地址列表拒绝显式的 0 端口。使用非标准端口时建议显式指定。示例见 [encrypted.yaml](examples/encrypted.yaml)。

TCP 和 DoT 配置 enable_pipeline 为 true，或使用 tcp+pipeline:// 和 tls+pipeline://，可以在同一条连接上并发转发。每条连接最多同时处理 64 个请求。第一笔事务 ID 随机，之后依次分配，用完全部 65536 个 ID 后换新连接。迟到或重复的应答不会交给后续请求。流水线在全进程最多保留 256 条空闲连接，默认空闲 10 秒。

### 上游选择与健康检查

在 sequence 中可用 `exec: $up primary backup` 限制本次调用的上游，按指定标签顺序选择，忽略重复标签。每个调用位置独立轮换，连接池和健康状态在同一组内共享。使用 [health_check](../docs/forward.md) 时，默认连续 3 次失败后摘除，5 秒后开始探测根域的 A 记录，单次探测超时 2 秒。主动取消不算失败，收到有效 DNS 应答就恢复。每组同时最多探测 3 个上游。全部不可用时立即向客户端返回 SERVFAIL。

### 规则热重载

命名集合支持 [auto_reload、manual_reload 和 reload_interval](../docs/rule-reload.md)。定时检查默认每 60 秒执行一次。更新时会在后台构建整个集合，解析失败或文件在加载期间变化时保留原有规则。嵌套的集合引用会自动看到更新。直接写在匹配器里的 &文件名只在启动时读取。

使用手动重载时，请设置顶层 `api: {http: "127.0.0.1:9091", status: false}`。启用 manual_reload 后，`POST /plugins/集合标签/reload` 成功返回 204，失败返回 500。该接口没有身份验证，建议仅监听回环地址。双栈系统上的通配地址（包括 `0.0.0.0`）会同时向 IPv4 和 IPv6 开放未鉴权的管理接口。当前原生 API 提供重载、反向查询、缓存管理、Prometheus 指标和状态页。

启用 info 日志时，`starting api http server` 事件的 `addr` 字段与 Go 一样保留配置原文。如果配置地址与实际绑定地址不同，可在标准错误的 `mosdns-rust native` 就绪提示中查看 `api bound` 后面的实际地址。例如，配置 `127.0.0.1:0` 时，从该提示读取系统分配的端口。配置或任一包含文件使用 dotenv 时，事件仍只显示已绑定的数值地址，不输出配置原文。

关闭状态页时，回环 API 对状态页的七个 GET 路径和 POST /status/trace 返回 HTTP 200 及纯文本接口目录，省略查询参数。此时不执行追踪，不提供流程图、脚本或样式。非回环监听器关闭状态页时，这些路径仍返回 404。

回环地址上，`/`、`/metrics`、状态页和插件管理路径使用不支持的请求方法时也返回 HTTP 200 和接口目录，普通未知路径同样处理。`HEAD` 只返回目录的响应头，不会触发清空缓存。目录不回显查询参数或请求正文。`/debug/` 下的分析路径另行处理。非回环监听器对未找到的插件路径和不支持的方法仍返回 404 或 405。

插件标签可以分层。例如标签 `team/set` 和 `team/set/` 都对应 `POST /plugins/team/set/reload`，两者不能同时挂载。反查插件标签自带尾斜杠时，请保留请求路径的尾斜杠。子插件的精确挂载优先于父级操作，例如标签 `team/flush` 会遮挡缓存 `team` 的清空接口。回环接口目录仍列出被遮挡的操作。目录中的普通标签按原文显示，发送请求时请对空格和非 ASCII 字符做 URL 编码。重载、清空和导入请求勿将层级分隔符写成 `%2F`。

状态页的 HTML、JavaScript 和 CSS 支持 `Range` 单段与多段字节请求。超过 200 段或各段长度之和超过文件大小时返回完整文件。嵌入的文件没有实体标签和修改时间。服务器先检查 `If-Match`，再检查 `If-None-Match`。例如前者不匹配会返回 412，前者通过后遇到 `If-None-Match: *` 会返回 304。只有这些条件允许发送内容时，带非空 `If-Range` 的范围请求才会返回完整文件。

如需[状态页](../docs/status.md)，在回环地址监听时省略 `status: false`，然后打开 `/status/`。其他地址默认关闭，显式设置 `status: true` 才启用。页面通过 `/status/graph`、`/status/upstreams` 获取流程图与上游统计，向 `/status/trace` 提交真实查询，会影响缓存、计数和上游流量。最多同时追踪 4 次，每次保留 1024 条事件和 32 条应答记录。`status_details: true` 会显示部分规则、IP 和上游地址，请只在受信任的网络启用。

启用 API 后访问 `GET /`，可查看当前可用的请求方法和接口路径。回环监听列出已配置的插件标签，其他地址显示 `{tag}` 占位符。

用 `GET /metrics` 抓取指标。默认暴露 `mosdns_build_info{version="..."} 1`（与 `mosdns version` 一致，便于确认运行中的二进制版本）。命名缓存按 tag 统计，forward 为插件统计整体失败次数，并为有标签的上游按 tag 和 upstream 统计连接、请求、超时、取消、健康状态与延迟。把 `metrics_collector incoming` 放在序列开头，可按 name 统计后续规则的请求量、处理中的请求数、失败数和有应答请求的毫秒延迟分布。Linux 还提供进程指标。CPU 时间和进程启动时间保留时钟节拍精度。虚拟内存和文件描述符上限取软限制。与 Go 版相同，两个 `process_network_*` 字节计数来自 `/proc/self/net/netstat`，覆盖进程所在的整个网络命名空间。Tokio 运行时按 worker 暴露 tokio_alive_tasks 和 tokio_global_queue_depth，支持 64 位原子操作的平台还提供 tokio_worker_busy_seconds_total 和 tokio_worker_parks_total。

`/metrics` 默认返回 Prometheus 0.0.4 文本。通过 `Accept` 也可以请求 1.0.0 文本或 `application/vnd.google.protobuf; proto=io.prometheus.client.MetricFamily; encoding=delimited`。Protobuf 还支持 `encoding=text` 和 `encoding=compact-text`。需要压缩时发送 `Accept-Encoding: gzip`。同时请求多种格式时，建议显式指定版本和权重。通配符与权重发生冲突时，按 Go 1.27.5 和 goautoneg 的比较顺序选择。已对照包含最多 90 项的 HTTP 请求。排序代码改编自 Go 标准库，分发时请保留 [Go 许可声明](GO-SORT-LICENSE)。

在支持 64 位原子操作的 Linux 上，设置 `MOSDNS_PPROF=1` 并将 `api.http` 绑定到回环地址，可从本机打开 `/debug/pprof/`。它会暴露启动参数、函数名称和地址，请只在可信的本地环境按需开启，避免通过代理公开。musl 静态版提供工作线程追踪与启动参数。Linux GNU 的 x86-64 和 AArch64 构建还支持以下采样功能。CPU 采样独占 SIGPROF 和 ITIMER_PROF，请勿与使用同一信号或计时器的其他分析器同时运行。

```sh
go tool pprof -top 'http://127.0.0.1:9091/debug/pprof/profile?seconds=10'
```

采样频率为 100 Hz，默认 30 秒，允许 1 到 60 秒。同一时间只接受一个请求。生成的 gzip 压缩文件含 Rust 符号，可用 pprof 离线分析。为降低信号处理期间死锁的风险，跳过 libc 等库内的采样，结果可能低估系统调用和分配器的开销。`/debug/pprof/symbol` 查询最近一次采样中的函数地址，`/debug/pprof/cmdline` 返回以零字节分隔的命令行。

### 工作线程追踪

`GET /debug/pprof/trace?seconds=1` 现在默认返回 Go 1.22 trace v2 二进制文件，也可显式指定 `format=go`。之前读取 Chrome Trace JSON 的脚本需要加上 `format=chrome`。两个格式采集同样的 Tokio 指标，包括活动任务数、全局队列长度、累计忙碌时间（微秒）和累计休眠次数。

```sh
curl -fsS 'http://127.0.0.1:9091/debug/pprof/trace?seconds=1' -o trace
go tool trace -d=parsed trace
curl -fsS 'http://127.0.0.1:9091/debug/pprof/trace?format=chrome&seconds=1' -o trace.json
```

可在 `go tool trace trace` 的用户任务列表选择 `Tokio worker N`，查阅对应工作线程的计数器日志。P0 和 G1 表示采样线程本身，等待区间对应两次采样之间的暂停。每个用户任务只用于归组一个工作线程的观测值。这个文件不能反映单个 Tokio 任务的调度、调用栈或 Go 运行时的垃圾回收。Chrome JSON 可直接用 Perfetto 查看计数器曲线。

常规采样间隔至少 50 毫秒，结束时补采一次。长时间、多线程采集会降低频率。时长默认为 1 秒，允许正小数，最长 60 秒。两种格式与其他采样请求共用一个名额。

### 线程创建分析

Linux GNU x86-64 和 AArch64 构建可用以下命令查看服务启动后创建的 DNS 工作线程、缓冲日志线程和 Tokio 阻塞池线程。需要在启动时启用 `MOSDNS_PPROF=1`，并让 API 实际绑定在回环地址。

```sh
go tool pprof -top http://127.0.0.1:9091/debug/pprof/threadcreate
curl -fsS 'http://127.0.0.1:9091/debug/pprof/threadcreate?debug=1'
curl -fsS 'http://127.0.0.1:9091/debug/pprof/threadcreate?seconds=5' -o threadcreate-delta.pb.gz
go tool pprof -top threadcreate-delta.pb.gz
```

线程成功启动后才计数，退出后保留累计值。标签 `worker`、`log-output` 和 `blocking` 分别对应上述三种来源。计数包括处理诊断请求本身所需的阻塞池线程，不含程序主线程及外部库自行创建的线程。每个来源最多回溯 48 帧，合计保留 256 种创建调用栈，超出后仅按来源累加。符号解析在导出时执行，裁剪符号的构建可能只显示地址。

`debug=1` 或 `debug=2` 返回文本。用 `seconds` 指定 1 至 60 的整数可下载该时间段内新增的线程，结果包含采样结束时间与实际时长。增量采样与文本模式不能组合。此接口与 CPU、堆和追踪共用采集名额。

### 锁竞争分析

GNU/Linux x86-64 和 AArch64 可用 `lock-profile` 构建诊断同步锁等待。默认构建和 musl 直接使用标准库的互斥锁。运行时仍需显式开启 `MOSDNS_PPROF=1` 并将 API 绑定到回环地址。以下命令在 rust 目录执行。

```sh
cargo build --locked --release --features lock-profile
MOSDNS_TEST_LOCKS=1 python3 tests/parity.py ../mosdns-go target/release/mosdns-rust -k native_lock_profile
```

启动上述程序，在有请求流量时执行以下命令。pprof 默认按累计等待时间排序，可加 `-sample_index=contentions` 查看次数。

```sh
go tool pprof -top http://127.0.0.1:9091/debug/pprof/block
go tool pprof -top http://127.0.0.1:9091/debug/pprof/mutex
curl -fsS 'http://127.0.0.1:9091/debug/pprof/block?seconds=5' -o block-delta.pb.gz
go tool pprof -top block-delta.pb.gz
```

`block` 按等待者尝试加锁的源码位置归类，`mutex` 将同一次等待归给它之前最后一次成功获取该锁的位置。两份报告描述同一批等待，不应相加。多线程排队时无法精确区分每位持锁者的贡献。数值包含线程调度延迟，不能当作持锁时长。

覆盖缓存分片、刷新去重、转储写入、限流、合并上游请求、连接池和流水线会话的同步互斥锁。仅统计首次尝试遇到竞争且随后成功取得锁的操作。在释放该锁后登记次数和等待纳秒数，增量报告以登记时间为准。采集会产生额外开销。只记录文件、行号和列号，不记录请求数据或堆栈。未覆盖异步锁、通道和第三方库。文本和增量参数与 threadcreate 一致。

### 异步任务与堆分析

使用以下单独构建可在相同的本地访问限制下查看 Tokio 异步任务栈。此选项使用 Tokio 不稳定接口，默认构建未启用。保留调试信息有助于定位内联函数。

```sh
RUSTFLAGS="--cfg tokio_unstable" CARGO_PROFILE_RELEASE_DEBUG=1 cargo build --locked --release --target-dir target/tasks
MOSDNS_TEST_TASKS=1 python3 tests/parity.py ../mosdns-go target/tasks/release/mosdns-rust -k native_task_profile
```

用 `MOSDNS_PPROF=1` 启动该构建后，可运行 `go tool pprof -top http://127.0.0.1:9091/debug/pprof/goroutine`。每个 Tokio 任务计一次，标注所属工作线程。任务同时等待多个分支时只选取第一个调用栈。追加 `?debug=1` 或 `?debug=2` 均返回含任务 ID 的文本树，展示全部已捕获的分支。没有 Tokio 等待点的任务可能缺少调用栈。工作线程分别采集，时间点会有差异。

快照会暂停各工作线程并重新轮询任务，繁忙时可能增加 DNS 延迟。仅在排查问题时手动使用。快照前后检查任务总数，超过 1024 个任务或未压缩结果超过 8 MiB 时返回 503。等待各线程响应的超时时间为 3 秒，无法中断已开始的同步采集和符号解析。这些检查不限制采集过程中的峰值内存。


#### 可选堆采样

Linux GNU 的 x86-64 和 AArch64 构建可启用 jemalloc 采样。以下命令在 `rust/` 下执行，构建需要 C 编译器和 make。配置的 `api.http` 必须监听回环地址，示例使用 127.0.0.1 的 9091 端口。

```sh
cargo build --locked --release --features heap-profile --target-dir target/heap
MOSDNS_PPROF=1 _RJEM_MALLOC_CONF=prof:true,prof_active:true,lg_prof_sample:19 \
  target/heap/release/mosdns-rust start -c config.yaml
```

另一终端执行 `go tool pprof -top http://127.0.0.1:9091/debug/pprof/heap`，查看采样时仍在使用的堆内存及分配调用栈。示例平均每分配 512 KiB 采一次样，结果是估计值。启用堆采样时关闭 CPU 采样和符号查询，避免两种分析器互相干扰。导出在后台线程完成，临时文件包含内存地址和程序路径，需有可写且可信的临时目录。采样和导出会增加 CPU、内存和磁盘开销。开销随采样调用栈数量增长。客户端断开后，已经开始的堆导出仍会运行到结束并占用采样名额。默认构建保留系统分配器。

如需把已经释放的内存也计入分配量，可在上述 `_RJEM_MALLOC_CONF` 值末尾添加 `,prof_accum:true`，然后用 `go tool pprof -top http://127.0.0.1:9091/debug/pprof/allocs` 查看累计分配字节数。此模式持续保留不同调用栈的信息，可能显著增加内存用量。没有累计样本时返回 HTTP 409。在用堆和累计分配量共用 64 MiB 的原始快照上限，超过上限时停止转换。

验证堆采样可执行 `MOSDNS_TEST_HEAP=1 python3 tests/parity.py ../mosdns-go target/heap/release/mosdns-rust -k native_heap_profile`。

### 过期缓存与热门预取

在命名 cache 的 args 里设置 lazy_cache_ttl（秒），控制非空成功应答自写入起的总保留时间。省略、零或负值时关闭。原 TTL 用尽但仍在保留期内时，立即返回 TTL 为 5 秒的记录，后台从缓存后的规则继续刷新。相同键一次只运行一个刷新任务，全进程同时最多运行 256 个，独立于监听器的前台并发上限。刷新失败后下次命中可重试。空应答、NXDOMAIN 和 SERVFAIL 不延长保留时间。

若希望在热门域名过期前提前后台刷新，可在命名 cache 的 args 中设置 `prefetch_threshold`（正整数，默认 `0` 关闭）、`prefetch_window`（过期前固定秒数，默认 `0`）和 `prefetch_ratio`（剩余 TTL 占原 TTL 的比例，范围 `[0, 1)`；开启 `prefetch_threshold` 且二者均为 0 时默认 `0.1`）。仅对非空成功应答生效：当未过期命中次数达到 `prefetch_threshold` 且剩余 TTL 落入刷新窗口时，直接返回当前有效应答（保留真实剩余 TTL），同时复用上述去重刷新队列在后台执行缓存后的规则。同一键同时只会触发一次后台刷新，与 `lazy_cache_ttl` 共享在途任务去重；后台刷新失败时保留原有效缓存，下次命中可重试。开启预取的命名缓存会在 `/metrics` 额外暴露 `mosdns_cache_prefetch_hit_total`、`mosdns_cache_prefetch_total` 和 `mosdns_cache_prefetch_err_total`。

### 缓存文件

命名和内联 cache 在 size 非正时均使用默认容量 1024。dump_interval 非正时使用默认间隔 600 秒。命名 cache 可设置 dump_file，例如 `args: {size: 8192, dump_file: cache.dump, dump_interval: 600}`。启动时读取 Go 的 mosdns_cache_v3 文件。损坏的文件会记录错误并以空缓存启动。每隔 dump_interval 秒（默认 600）检查一次，累计至少 1024 次写入后保存快照。在正常收到 SIGTERM 或 SIGINT 时也会保存。先写临时文件，再在同目录替换旧文件。配置检查不会读取或改写缓存文件。

支持与 Go 互读 ECS 分区和对应的上游作用域。跳过超过 16 KiB 的记录、问题与键不匹配或子网不一致的记录。恢复时会遵守新配置中更短的负缓存期限。切换版本前建议保留原文件备份。

启用上面的 api 配置后，命名缓存可通过 `GET /plugins/标签/dump` 导出、`POST /plugins/标签/load_dump` 导入二进制快照，或用 `GET /plugins/标签/flush` 清空。导入会合并记录，解析失败时返回 400 和纯文本诊断，不修改缓存。每个 gzip 数据流的文件名和注释各限 511 字节，首个数据流的文件名须为 `mosdns_cache_v3`。请仅向受信任的客户端开放接口，任何能访问的人都能查看、注入或清空缓存。传输使用系统临时目录，每次最多同时处理两个缓存管理请求。上传和下载传输各限 120 秒，快照限制为压缩后 512 MiB、解压后 4 GiB。管理接口也支持多段标签，例如 `/plugins/team/store/dump`。

### 按规则控制缓存读写与按域名清理

除默认读写一体的 `$缓存标签` 外，序列中支持三个精细控制动作：

- `cache_read $缓存标签`：只读取缓存（命中时仍按配置触发惰性刷新或热门预取），未命中时不注册写回，避免将后续 FakeIP 或临时结果写入缓存。
- `cache_write $缓存标签`：跳过查缓存；若当前已有可缓存应答则立即写入，否则在当前序列退出时写回。
- `no_cache`：将当前请求分支标记为不可缓存，跳过已挂起的延后写回（例如在匹配到 FakeIP 网段 `matches: resp_ip 198.18.0.0/15` 后执行 `no_cache`）。

如需按上游或客户端隔离缓存，只需声明多个独立的命名 `cache` 插件（例如 `cn_cache`、`overseas_cache` 或按 `client_ip` 分流到不同缓存实例），无需额外分区字段。命中缓存后若不立即执行 `accept`，可继续执行后续规则（例如改写 TTL、写入 `ipset`/`nftset` 或打标）：

```yaml
- exec: cache_read $real_cache
- matches: has_resp
  exec: ttl 60-300
- matches: has_resp
  exec: accept
- exec: $upstream
- matches: "!resp_ip 198.18.0.0/15"
  exec: cache_write $real_cache
```

按域名清理缓存可通过 `GET /plugins/标签/flush?domain=example.com` 执行，返回 `{"removed":N}`（不带 `domain` 参数时仍清空整库并返回空正文）。支持可选参数 `subdomains=true`（同时清理 `*.example.com`，严格按标签边界匹配，不会误删 `notexample.com`）和 `qtype=A|AAAA|65|...`（仅清理指定记录类型）。缓存按客户端**查询问题名（QNAME）**索引：清理某域名不会扫描并删除 CNAME 指向该域名的其他别名条目，如需清理别名应直接传入该别名本身。

### 沿 CNAME 链重新匹配分流规则

默认不改写或追查应答中的 CNAME，完整保留原始应答。需要按别名目标重新走分流序列时，可显式声明命名插件 `cname_follow` 并在序列中调用 `$标签`（可配合 `matches: cname $集合` 限定触发条件）：

```yaml
- tag: follow_cname
  type: cname_follow
  args:
    exec: dispatch     # 用于按别名目标重新匹配的序列或可执行插件（必填）
    max_depth: 8       # 最大跟踪 CNAME 跳数，默认 8，允许 1–32
    mode: any          # any（默认）| only_cname | with_address
    flatten: false     # 默认 false 保留完整 CNAME 链；true 时在安全条件下扁平化
```

- **模式区分**：`only_cname` 仅在当前应答只含 CNAME 链且缺少终点记录时触发追查；`with_address` 仅在应答同时含 CNAME 链与终点 A/AAAA 地址时触发；`any` 对两者均生效。显式查询 `CNAME`（qtype 5）或 `ANY`（qtype 255）不会触发改写。
- **环路与深度保护**：同时检测报文内多跳与跨跳环路，并在超过 `max_depth`、下游执行失败或返回 `SERVFAIL`/`REFUSED` 时安全中止并保留原应答。若终点返回无地址应答（NODATA / NXDOMAIN），仍保留完整 CNAME 链，避免使纯别名应答失效。
- **可选扁平化对 TTL 与 DNSSEC 的影响**：启用 `flatten: true` 时，会将终点记录的属主名改写为原问题名，并将其 TTL 钳制为整条 CNAME 链与终点记录 TTL 的最小值（`min(cname_ttls, record_ttl)`），防止缓存超过任一别名 TTL。若客户端开启 `DO=1`，或任一参与应答带 `AD` 标志或含 `RRSIG`/`SIG`/`NSEC`/`NSEC3`/`TKEY`/`TSIG` 记录，会自动跳过扁平化并保留原 CNAME 链，避免破坏 DNSSEC 签名校验。

### 现有完整配置

原生检查会拒绝未实现的字段或插件，以及要求关闭证书验证的配置。不会跳过不认识的策略继续解析。需要这些能力时可保留现有 Go 启动方式，或显式提供原版程序的绝对路径。

```sh
go version
export CGO_ENABLED=0
go env CGO_ENABLED
go build -o "$PWD/mosdns-go" .
MOSDNS_GO="$PWD/mosdns-go" "$bin" config check -c config.yaml
MOSDNS_GO="$PWD/mosdns-go" "$bin" start -c config.yaml
```

设置 MOSDNS_GO 后，如原生配置编译失败，启动器在绑定端口之前通过 exec 把原始 CLI 参数和整份配置交给 Go 校验或运行，终端会明确提示。此时处理请求的是 Go。未设置时直接退出。需要验证 Rust 时请清除 MOSDNS_GO，并检查启动消息中的 native UDP 或 native TCP。监听端口绑定失败不会触发回退。

**注意空域名规则的匹配范围。** 与 Go 一致，字符串 `"domain:"`、`"keyword:"` 和 `"regexp:"` 会匹配所有域名，包括根域。`"full:"` 只匹配根域。`domain_set.exps` 列表中的空字符串和 `null` 也会匹配所有域名。请区分 `exps: [null]`（匹配全部）和 `exps: null`（没有内联规则）。文本文件的空行以及 `domain_set` 和 `ip_set` 的 `files` 列表中的空字符串和 `null` 均会跳过。生成规则时请过滤意外的空值。类型留空时采用插件默认值，例如 `":example.test"` 在域名集合和 `qname` 中也能匹配子域，在 `hosts`、`redirect` 中只匹配该域名本身。

## 并发、缓存和故障

- 每个工作线程有一个 Tokio 事件循环，使用 SO_REUSEPORT 按流分配请求。默认按可用 CPU 数选择，最多 32。MOSDNS_WORKERS 可设为 1 至 256。单个客户端源端口可能始终落在同一线程。通配监听通过 IP_PKTINFO 或 IPV6_PKTINFO 选择回复源地址。Linux 上 UDP 服务使用 recvmmsg，一次读取已到达的至多 8 个数据报，不等待凑满。每个工作线程的监听器共享约 512 KiB 接收缓冲。通配监听保留每个数据报的目标信息，逐包选择应答源地址。绑定单个地址时，同一批内可立即返回的多个应答以及同一调度周期内完成的异步 UDP 回包均可通过 sendmmsg 批量发送，部分成功时只逐包补发余下的数据报。批量接收或发送不可用时，监听器会对相应操作切回逐包处理。
- 各线程共享分片 LRU，容量为各分片之和。缓存键包含原始域名、查询类型、类别，以及 RD、AD、CD、DO 标志。不同的 EDNS UDP 大小可以复用应答。把 ecs_handler 放在 cache 前，按实际发送的地址族、源前缀长度和掩码后的地址分区。上游返回更宽的作用域不会扩大缓存命中范围。客户端子网尚未处理、实际发送或上游返回多个 ECS、应答子网不匹配或分支改变子网时跳过相应的缓存读写。ecs_handler 的 forward 只取客户端首个 ECS。缓存把验证过的报文和每条记录的 2 字节 TTL 偏移存入同一块共享内存，导出快照时复用这块内存。应答和导出文件只包含报文本身，导入时重建偏移。命中时更新 ID、按单调时钟扣减 TTL，保留 OPT 标志。跳过 TC、超长消息和本地产生的超时错误。默认 NXDOMAIN 保存 30 秒，收到的 SERVFAIL 保存 5 秒，设为 0 可分别禁用。
- 每个 forward 实例只合并除 ID 外逐字节一致的在途请求。UDP 以及未开启流水线的 TCP 和 DoT 独占连接到指定对端的套接字，验证应答方向、ID、问题和报文结构。竞速取先到的 NOERROR 或 NXDOMAIN，其他有效应答留作本轮后备。整条处理链预算 5 秒，转发预算按剩余轮数分配。非流水线 UDP、TCP 和 DoT 在成功校验后才将连接放回池中，取消和超时会关闭相应连接。DoH 使用 DNS ID 0 和独立的 HTTP 连接池，每个拨号地址最多保留 8 条空闲连接，默认空闲超时 30 秒。HTTP/2 支持多路复用。
- Rust 的 udp_server.args.max_concurrent 只限制每个监听器等待转发或 sleep 的请求，包括合并后的等待者。默认 4096。满额时新的等待请求快速返回 SERVFAIL，本地应答和缓存命中继续工作。zero 同名选项限制所有处理中的请求，触顶丢包。要三版共用配置，请省略该字段。
- 非流水线 UDP、TCP 和 DoT 每个拨号地址每种传输最多保留 64 条空闲连接，全进程最多保留 256 条。UDP 空闲 300 秒，截断应答触发的 TCP 回退连接空闲 10 秒。直接配置的 TCP 和 DoT 默认 10 秒，正数 idle_timeout 可覆盖默认值。单次转发预算还剩一秒以上时，UDP 未收到有效应答会每秒在原套接字上重发相同报文，重发不延长截止时间。UDP 每个套接字最多处理 64 次查询，使用随机且不重复的事务 ID，源端口可能连续复用。TCP 和 DoT 从随机 ID 开始依次分配，用完 65536 个 ID 后换新连接。
- 每个等待中的独立上游尝试会占用文件描述符，部署时按监听器数、并发、竞速宽度设置文件描述符限制及临时端口余量。共享接收缓冲按工作线程分配。非阻塞 UDP 发送遇到内核拥塞可能丢包。不要将未设置访问控制的递归服务暴露到公网。

## 验证

```sh
cd rust
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --release --locked
python3 tests/udp.py target/release/mosdns-rust -v
# 在仓库根目录构建 mosdns-go 后，比较 Go 和 Rust 的实际应答
python3 tests/parity.py ../mosdns-go target/release/mosdns-rust -v
# 可选。逐个替换配置清单中的标量，输出每组检查的退出码
MOSDNS_TEST_SCALARS=1 python3 tests/parity.py ../mosdns-go target/release/mosdns-rust -k enabled_plugin_inventory > scalars.jsonl
```

在 x86-64 Linux 上，安装 musl-gcc 与 Rust 对应目标后，也可以在同一主机验证静态构建。测试脚本用 `MOSDNS_TEST_LIBC` 区分目标程序和 Python 所使用的 C 库。它会检查静态版的追踪和启动参数，并验证采样接口没有注册。

```sh
rustup target add x86_64-unknown-linux-musl
cargo build --release --locked --target x86_64-unknown-linux-musl
exe=target/x86_64-unknown-linux-musl/release/mosdns-rust
MOSDNS_TEST_LIBC=musl python3 tests/parity.py ../mosdns-go "$exe"
python3 tests/udp.py "$exe"
```

集成测试仅使用本机回环，覆盖来源地址、IPv6、EDNS、错包过滤、请求合并、过期重查、重试、竞速、TCP 回退、DoT 证书验证、TCP 流水线与半帧、并发上限和超时恢复。

在支持非特权用户命名空间、网络命名空间、ipset 和 nftables 的 Linux 上，可从 `rust/` 执行额外的内核测试。驱动为每个程序单独创建新命名空间，核对与原网络隔离后启用回环网卡。第一项测试创建临时集合并读取写入结果，不添加防火墙链或过滤规则。内核不支持 SO_RCVMARK 时跳过接收端标记检查。第二项测试另建隔离的上游网络命名空间，以两对 veth 验证 UDP 和 TCP 的默认路由、全局网卡绑定与上游覆盖，不依赖 ipset 或 nftables。若系统禁用用户命名空间，测试会退出。

```sh
CGO_ENABLED=0 go run -mod=readonly ./tests/testdata/netfilter ../mosdns-go target/release/mosdns-rust
CGO_ENABLED=0 go run -mod=readonly ./tests/testdata/netfilter ../mosdns-go target/release/mosdns-rust --routes
```

### 在隔离环境验证 OpenRC

在 Debian 13 amd64 上，先准备来自可信发行源的 `openrc`、`librc1t64`、`libeinfo1` 和 `busybox` 软件包。用 `dpkg-deb -x` 将四个包解到同一个空目录。测试会运行其中的程序，并通过主机的 `ldd` 解析依赖。请使用可信的构建和软件包。主机需提供 Python 3.10 或更高版本、iproute2、util-linux、chroot 及上述包的系统动态库。

在 `rust/` 下用普通用户执行以下命令，将第一个参数替换为解包目录。测试需要用户、PID、挂载和网络命名空间支持。

```sh
python3 tests/openrc.py /path/to/debian-tree target/release/mosdns-rust
python3 tests/openrc.py /path/to/debian-tree target/x86_64-unknown-linux-musl/release/mosdns-rust
```

测试在临时根目录准备 default 运行级别并启动真实的 rc-service 与 supervise-daemon，仅启用隔离网络中的回环网卡。它会检查服务启用链接、带空格的路径、启动及重启后的 DNS 应答、进程更换、停服后端口释放和卸载清理。命名空间的 PID 1 负责回收子进程。此测试不覆盖系统引导过程。

### 在虚拟机验证 procd 与 systemd

在 Debian 13 x86-64 上准备 Python 3.11 以上版本、GNU tar、find、cpio、ldd、qemu-system-x86_64、systemd 257（含 systemd-executor 和 systemctl）及 busybox-static。将 [OpenWrt 24.10.5 官方目录](https://downloads.openwrt.org/releases/24.10.5/targets/x86/64/)中的内核和根文件包放到同一目录。脚本核对这两个文件的 SHA-256。请仅使用可信的本机构建和软件包，systemd 测试会通过 ldd 解析依赖。

在 `rust/` 下用普通用户执行。将 vm 和静态 BusyBox 路径替换为本机位置。

```sh
vm=/path/to/images
kernel="$vm/openwrt-24.10.5-x86-64-generic-kernel.bin"
python3 -I tests/service_vm.py procd "$kernel" "$vm/openwrt-24.10.5-x86-64-rootfs.tar.gz" target/x86_64-unknown-linux-musl/release/mosdns-rust
python3 -I tests/service_vm.py systemd "$kernel" /path/to/busybox-static target/release/mosdns-rust
```

测试用 QEMU 软件模拟启动临时内存根文件系统，不挂载主机磁盘，不创建网卡。虚拟机内由 procd 或 systemd 担任 PID 1。脚本验证安装、带空格路径、启停、重启换进程、DNS 应答、端口释放和卸载，还会调用 OpenWrt 的 S50 和 K02 链接或启动 systemd 的 multi-user.target。这里测试精简的启动环境，未覆盖完整发行版开机和路由器硬件。

## 本机 UDP 吞吐量复测

本地应答和缓存命中直接在接收循环中执行，查询借用接收缓冲。只有规则实际走到 forward 或非零 sleep 时才复制查询、创建异步任务。转发完成后从下一条规则继续，子序列返回时写入该层缓存。

`tests/compare_udp.py` 默认使用回环地址。加上 `--wildcard` 会在所有网卡上临时监听随机 UDP 端口，建议仅在隔离网络中使用。

在 `rust/` 目录用 release 模式构建服务和压测客户端。确保回环 UDP 5353 端口空闲，第一终端启动单工作线程服务。

```sh
cargo build --release --locked --bins --example udp_bench
env -u MOSDNS_GO MOSDNS_WORKERS=1 target/release/mosdns-rust start -c examples/core.yaml
```

确认启动日志显示 `native UDP`，在第二终端的同一目录运行 `target/release/examples/udp_bench`。客户端使用同一源端口，分批发送 `local.test A`，每批 64 个。预热 10,240 次后统计 256,000 个应答，超时、ID 重复或应答校验失败会中止。比较版本时使用同一客户端，交替启动两个服务版本，取多轮 QPS 的中位数。

示例配置预热后测量缓存命中。要测本地规则，在配置副本中删除 resolve 序列开头的 `$local_cache` 和对应的 `has_resp` / `accept` 两步，再重启服务。两种测量均不经过上游。

在有至少 4 个可用逻辑 CPU 和 `taskset` 的 Linux 上，可以运行[自动对比](tests/compare_udp.py)。先构建两端服务与上述客户端。脚本自动选择回环端口，每轮为两端各启动一个新进程，逐轮交替顺序。默认跑 5 轮，可用 `--rounds` 和 `--cases cached local forward multi` 选择次数与场景。

```sh
python3 tests/compare_udp.py ../mosdns-go target/release/mosdns-rust
```

使用 `--cases regex-hit regex-miss` 对照 [大型正则列表](PARITY.md#大型正则列表)中的精确匹配路径。两个场景均禁用缓存，以 256 条首尾锚定的域名正则匹配 `local.test`。未命中场景将条件取反，两组都返回相同的地址记录。此测试不衡量复杂正则的分组查询。

使用 `--cases codes` 单独测试数字列表。此场景关闭缓存，将本地应答的匹配条件改成 4,096 个倒序排列的 qtype，查询命中最后的 A 类型。比较旧版 Rust 时加 `--baseline-rust` 并将第一个路径改为旧版可执行文件。

每行 JSON 给出单轮结果或场景汇总。QPS 和 P50、P99 各取多轮中位数。延迟从一批 64 条请求开始发送算起，到最后一个应答校验完成为止，单位为微秒。服务进程 CPU 秒数取算术平均值，来自 /proc，包括启动与预热，精度受系统时钟节拍限制。

要单独测量填充缓存时的常驻内存和吞吐量，在有至少两个可用逻辑 CPU 和 `taskset` 的 Linux 上运行下列命令。两端均使用 Rust release 版本。每轮交替启动进程，在回环地址上每批查询 32 个新域名，共 65,536 个。缓存容量设为 131,072 条。脚本从 /proc 读取服务启动后与填充后的 VmRSS，按轮报告填充后的常驻内存、增量、服务进程 CPU 秒数和吞吐量，最后一行给出中位数。增量也包括分配器及运行时内存。采样后从回环地址的 /metrics 检查缓存条目数和查询数都为 65,536，命中数为零。

```sh
python3 -B tests/compare_cache.py 旧版路径 target/release/mosdns-rust --rounds 12
```

## 无缓存 UDP 转发基准

在 `rust/` 下使用同一套 release 构建，第一终端执行 `MOSDNS_WORKERS=1 target/release/mosdns-rust start -c examples/forward.yaml`。第二终端执行 `target/release/examples/udp_bench --forward`。客户端在本机 UDP 5301 启动测试上游，向本机 UDP 5353 分批发起不同域名的查询，预热后统计 64,000 次转发。程序核对应答 ID、问题、地址和上游收到的请求数。结果仅反映本机转发开销，不包含公网延迟。

多客户端转发测试使用同一份 forward.yaml。将服务端设为 `MOSDNS_WORKERS=2`，运行 `target/release/examples/udp_bench --forward-multi`，用 32 个独立源端口发送每批 64 次查询。除核对完整应答和上游请求数外，还会核对每个应答所在的 UDP 流。每个 forward 的在途请求表分为 16 个分片，比较时忽略客户端 ID，逐字节核对原始查询的其余部分和出站选项。
