# 更新日志

本 mod 的主要改动记录在这里，上游项目的改动见 [AdGuard Home 更新日志][upstream]。

[upstream]: https://github.com/AdguardTeam/AdGuardHome/blob/master/CHANGELOG.md

## v2026-12-06

### 新增

- **出站剥 ECH**（`dns.strip_ech`，默认 `true`）：上游回来的 HTTPS 记录里若带 `ech` 参数（SvcParamKey=5），在写给客户端之前摘掉；`alpn`、地址提示等其它参数不动。开着时客户端拿不到 ECH 配置，只能走明文 SNI，SNI 过滤因此看得见它要连的域名；关掉则原样透传，客户端可以继续用 ECH，代价是那类连接对 SNI 过滤不可见。
- **明文 HTTP 的 Host 拦截**（`internal/snifilter/host.go`、`sni_filter.http_ports`）：SNI 只能看见 TLS 连接，直连 IP 的明文 HTTP 请求没有 SNI，却被 Host 头暴露。现在 `http_ports`（默认 `[80]`）里的连接改按请求头判定：解析请求行与 `Host:` 头（大小写不敏感、去掉端口、IPv6 字面量保留方括号），命中规则同样注入 RST 并写进查询日志。判定与 TLS 连接共用同一套过滤规则，「撤掉 IP 层拦截、只按域名判决」这条路因此才成立。数据不够时返回「需要更多」，等下一个 TCP 段再判。
- `doc/AdGuardHome.yaml.example`：补上 `http_ports`，并去掉已删除的 `drop_quic` 说明。
- **强力模式**（`filtering.blocking_mode: strong`）：被拦截的域名回**空解析（NODATA）**，同时对命中规则的 TLS 连接注入 RST。也就是把上面那条 SNI 阻断与 DNS 拦截合成一个开关：应用自己走 DoH（443 端口）或直连 IP 时本来绕过 DNS 过滤，现在也会被 RST 断掉。选这个模式会自动启用 SNI 过滤——`sni_filter` 段里已经没有 `enabled` 键，代码里也没有因为配置没开而跳过注册的路径；在界面里切换时，DNS 那一半立刻生效，RST 那一半会在配置保存时同步启停，不用重启。实现见 `internal/dnsforward/msg.go` 的 `BlockingModeStrong` 分支与 `internal/home/dns.go` 的 `syncSNIFilter`。
- **SNI 拦截加固**（`internal/snifilter/`）：NFQUEUE 回调新增**快速短路**——只做纯字节比对，非 ClientHello 包零分配、不写日志地立刻放行，只有可能带 SNI 的包才进连接表；包结构与握手缓冲用 `sync.Pool` 复用。**删除 `sni_filter.enabled`**：strong 模式下无条件注册队列，配置与代码里都不再有「因为没开而跳过注册」的路径。新增**队列丢失自愈**：用 `epoll` 监听 netlink socket 的 `EPOLLHUP`/`EPOLLERR`（不可用时退回 `poll`），内核断开队列时立刻重建并重新注册，事件驱动、不轮询。
- **SNI 进查询日志**：每条解析出 SNI 的 TLS 连接都会写进查询日志，放行的也写——域名就是 SNI，能看到实际连了哪些域名。记录的原因与 DNS 查询分开：被拦的是 `FilteredSNI`（界面显示「已阻止（SNI）」），放行的是 `NotFilteredSNI`（界面显示「已处理（SNI）」），两者都带上命中的规则——命中允许规则的 TLS 连接虽然不再显示成「允许项」，规则本身仍写在详情里。这样一眼就能分辨哪些行是 TLS 连接、哪些是 DNS 查询；接口侧也可以用 `reason=12`（被拦）与 `reason=13`（放行）单独筛。SNI 记录还带**连接的目标地址**（`destination`，形如 `192.0.2.1:443`），补上 DNS 查询本来就没有的那一维——DNS 侧只知道域名，不知道应用最终连到哪个 IP，分析时有用。两者在查询日志里归入独立的「SNI」状态筛选，见下文的「查询日志新增「SNI」状态分类」。主日志不再逐条打印 SNI，只在启动、停止与出错时写。
- **规则由外部脚本维护**：AdGuardHome 不再安装、清理 iptables 规则，只开 NFQUEUE、读包、发 RST；把包送进 `AGH_SNI` 链的规则交给外部脚本（Magisk 模块的 `iptables.sh` 就是这么接的，逐端口建规则，`--queue-bypass` 必带，队列号从 `sni_filter.queue_num` 读）。`sni_filter.ports` 用于用户态的快速短路（只有目的端口在列表里的包才进入解析），`drop_quic` 仍是描述性字段，AdGuardHome 不据此安装规则，保留仅为兼容旧配置；`uids` 已从代码与配置模板中删除，“哪些进程被接管”改由模块脚本用内核态的 `iptables -m owner`（对 root/AGH 自己放行）判定，旧配置里的 `uids` 会被静默忽略；早期为同时支持两种模式而加的 `manage_rules` 开关已删除。
- DNS 设置页的「拦截模式」重新出现两个选项：默认与强力模式（其它模式的后端实现仍在，界面不提供）。语言键 `strong` / `blocking_mode_strong` 见 `client/src/__locales/`。
- **SNI 阻断**（`sni_filter` 配置段，默认关闭，仅 Linux）：在 `filter` 表的 `OUTPUT` 链上用 NFQUEUE 读取每条 TLS 连接开头的 ClientHello，取出明文 SNI，命中过滤规则就注入 TCP RST 断开连接。它补的是 DNS 过滤的洞——应用自己走 DoH（443 端口）或直连 IP 时，DNS 层看不到；这里复用同一套过滤规则，不需要另外维护清单。需要 root 与内核支持 `connbytes`、`NFQUEUE`，缺任何一个只会记日志，不影响 DNS。新代码在 `internal/snifilter/`，配置与机制见 `doc/AdGuardHome.yaml.example` 与 [HANDOVER.md](HANDOVER.md) 第 2.6 节。
- `doc/AdGuardHome.yaml.example`：按本 mod 删减后的结构生成的配置参考模板，逐段说明哪些功能保留、哪些属于已删除功能。它只是参考，安装并不需要。
- 依赖：新增 `github.com/florianl/go-nfqueue/v2`（纯 Go，不破坏 `CGO_ENABLED=0` 的交叉编译）。

### 变更

- **查询日志新增「SNI」状态分类**（`client_v2/`）：状态下拉多出一项 SNI，对应后端 `reason` 里的 `FilteredSNI` 与 `NotFilteredSNI` 两条；这两条同时从原来的「已阻止」「已处理」里摘掉，两类 SNI 记录不再混进 DNS 查询的状态统计里。后端不改——查询日志接口本来就按 `reason` 字符串过滤；前端的状态到原因映射（`stores/queryLogs.ts` 的 `STATUS_TO_REASONS`）、下拉项（`QueryLog/blocks/Header`）与本地分组（`QueryLog/helpers.ts` 的 `getQueryStatusKey`）一起加了这个分类，否则后端返回的 SNI 记录会被本地分组过滤成空列表。语言键 `query_log_sni` 见 `client_v2/src/__locales/en.json`。
- **SNI 过滤：跨 TCP 段拼接、IPv6 扩展头、暂停联动、内存上界**（`internal/snifilter/**`、`internal/home/dns.go`）：入口闸门从 `isTLSHandshake` 换成 `needsInspect`——以 ClientHello 开头的新连接照旧零分配短路，已跟踪连接的后续包（含已判决为拦截的连接）也会进入解析，并按 TCP 序号去重重传、缓存乱序，补齐缺口后再解析；此前只要 ClientHello 跨了一个 TCP 段就永远拼不起来，真实浏览器/App 因此可能完全没有 SNI 记录。IPv6 的 hop-by-hop、routing、destination options、AH 与首片现在都能解析（`upperLayer` 由闸门与解析共用），ESP、no-next-header 与非首片放弃并在 debug 里说明。flow 表不再在上限处 `clear` 整张表（那会把已拦截连接的判决一起丢掉）：改成先淘汰最旧的已判决连接、再淘汰最旧的未判决连接、仍不够就放弃本次新建并计数，同时新增全局握手缓冲预算 16 MiB 与乱序缓冲上限。暂停保护现在会真正影响 SNI：暂停时队列不重建（同号队列重开会 EBUSY），只把状态推给过滤器，连接照旧解析并写 SNI 查询日志，但不发 RST、不返回 DROP，恢复后立即重新拦截。
- **在线更新加解压限额**（`internal/updater/updater.go`）：原来只限制下载的压缩包（`MaxPackageFileSize`，32 MiB），解压出来的字节没有任何上限——一个几 MiB 的包能写出 GiB 级文件。现在解压阶段单独限额：**单文件 128 MiB、累计 256 MiB、条目数 64**，tar.gz 与 zip 两侧都按「中央目录/头部声明的尺寸预检 + 实际写入字节数复核」两道关，任一超限立刻中止并报错（zip 侧还用 `ioutil.LimitReader` 兜住伪造尺寸的条目）；失败路径不变，`defer clean` 照旧删掉临时目录，已安装版本不受影响。注意这三个上限是**解压后**的尺寸，与下载阶段的 `MaxPackageFileSize` 不是一回事。同一批还加了启动警告：`sni_filter.uids` / `sni_filter.drop_quic` 是描述性字段，AdGuard Home 不安装 netfilter 规则，配了这两个键时启动会 warn 说明实际行为由操作方脚本决定。
- **前端换成新版 SolidJS 界面（`client_v2`）**：AdGuardHome v1.0.0-b.1 起上游默认构建 `client_v2`（`Makefile` 的 `CLIENT_DIR = client_v2`，`NEXTAPI = 0`），本 mod 同步切换，只换界面不换后端——新界面继续通过 orval 从 `openapi/openapi.yaml` 生成客户端、调用经典 `/control/*` 接口。`.twosky.json` 新增 `home_v2` 项目，语言同样只留 English / 简体中文 / 繁體中文，`locales.generated.ts` 重新生成。原有删改搬到新界面：DHCP、已阻止的服务、客户端设置、加密设置（Protocols）、设置指导这几个页面连同路由与菜单一起去掉；常规设置只留查询日志与统计；DNS 设置去掉访问设置；首页去掉客户端排行与被拦截威胁/成人网站/安全搜索三个卡片。查询日志与自定义规则页里相应的「已阻止的服务」「安全搜索」「仅对此客户端拦截 / 不给这个客户端解析 / 加为持久客户端」入口、以及 `stores/{services,dhcp,clientForm,access}.ts`、`TopClients` / `TopClientsPage` / `DisallowDialog` / `ClientBlockConfirm` / `SafeSearchModal` / `FiltersConfig` 等死代码一并删除；API 客户端按本仓库的 `openapi/openapi.yaml` 重新生成，不再声明早已删掉的接口。mod 的强力模式也进了新界面的拦截模式选项（同时在 `openapi` 的枚举里补上 `strong`）。
- **同步上游基线到 AdGuardHome v1.0.0-b.1**（commit `73d4aab`，2026-09-30）：把上游 14 个提交合并进本 mod。Go 工具链与依赖升到 `go 1.27.1`、`dnsproxy v0.85.0`、`golibs v0.35.16`、`miekg/dns v1.1.73`、`quic-go v0.63.0` 等；后端带上上游的 ratelimit 白名单、dnscrypt 配置校验、`MsgHdr` 与 `slices.Backward` 等改动，前端带上过滤器与 tracker 数据更新。本 mod 有意保留的删减（DHCP、安全搜索、已阻止的服务、加密设置，以及 `internal/configmgr` 的未使用重构）没有随合并复活。
- 配置迁移不再写入已删除功能的键：`internal/configmigrate` 的 v4、v18、v19、v21、v22、v26 不再生成或搬运 `use_global_blocked_services`、`safe_search`、`safesearch_cache_size`、`blocked_services`，而是把它们从老配置里删掉。迁移链路本身不变，老配置照旧能升到 schema 34。
- 同步更新迁移的测试数据与单测期望值，并修正 `internal/filtering/reason.go`、`internal/home/clients.go`、`internal/querylog/` 的 `gofmt` 对齐。
- 在线更新改用自己的更新源：新增仓库根目录的 `version.json`，`updater.DefaultVersionURL()` 指向它，发版工作流每次发版自动把它改成新版本号、发布页地址与 arm64 压缩包地址。arm64 构建默认检查更新（`--no-check-update` 可关，本地测试用的 amd64 不检查，因为不发这个包）；`--update` 也随之指向自己的版本，不会再把自己换成官方版。
- 版本号支持预发布后缀：`v2026-09-25-beta`、`v2026-09-25-rc.1` 这类 tag 会被原样用作版本号，并按 GitHub 预发布发布，不抢占「最新版本」。
- 发版只提供 arm64：Release 里放 `AdGuardHome_linux_arm64.tar.gz` 与配套的 `checksums.txt`；amd64 只上传到 Actions 产物 `AdGuardHome-linux`，供本地测试。

### 移除

- 「家长控制」与「安全浏览」两个检查整体删除：
  - 后端：`internal/filtering/hashprefix/**`（哈希前缀查询客户端）、`filtering.Checker` 接口、`filtering.Config` 里的两个 checker 与 `Settings` 里的两个开关，以及 host 判定流水线里的这两项。
  - 接口：`/control/parental/{enable,disable,status}`、`/control/safebrowsing/{enable,disable,status}` 六个接口，连同 `openapi/openapi.yaml` 的 tag、路径与 `blocked_parental`/`blocked_safebrowsing` 两个筛选值。
  - 配置与客户端：`parental_enabled`/`safebrowsing_enabled`、`parental_block_host`/`safebrowsing_block_host`、两个 cache size，以及每个客户端的同名开关（yaml 与 JSON 各一份）；老配置里残留的键会被忽略，不影响启动。
  - 统计：`/control/stats` 的 `replaced_parental`、`replaced_safebrowsing`、`num_replaced_parental`、`num_replaced_safebrowsing` 四个字段。
  - 前端：自定义规则页与查询日志详情页的「禁用家长控制 / 禁用安全浏览」动作、查询日志的「威胁 / 家长控制」原因筛选，以及配套的 26 个语言键。
  - 编号保留：`filtering.Reason` 的 4、5 与 `stats.Result` 的 3–5 改为占位符，查询日志与统计文件按数值存储，重排会让历史记录错位。
- 页脚去掉「隐私政策 / 报告错误 / 更新日志」三条指向上游站点的链接。
- 「DHCP」功能整体删除，不再只是删界面：
  - 后端：`internal/dhcpd/**`（DHCPv4/v6 服务器、租约库、静态租约、RA，约 4200 行）、它依赖的 `internal/dhcpsvc/**`，以及 `internal/aghnet` 里只服务于 DHCP 的探测代码。
  - 接口：`/control/dhcp/status|interfaces|set_config|find_active_dhcp|add_static_lease|remove_static_lease|update_static_lease|reset|reset_leases` 九个接口，以及 `openapi/openapi.yaml`、`AGHTechDoc.md` 里对应的描述。
  - 配置：`dhcp` 配置段、`/control/status` 的 `dhcp_available`、`clients.runtime_sources.dhcp`。老配置里残留的这些键会被忽略，不影响启动。
  - 客户端与 DNS：不再按 DHCP 租约识别客户端（包括按 MAC 反查 IP），也不再从租约解析本地主机名与 PTR。
  - 依赖：`go.mod` 里删掉 `insomniacslk/dhcp`、`google/gopacket`、`gopacket/gopacket`、`go-ping/ping`、`mdlayher/ethernet`、`mdlayher/packet` 六个直接依赖。

### 修复

- **v6 DNS 队列的拦截此前完全失效**（`internal/snifilter/dnsqueue_linux.go`），三处叠加造成，全部修复：
  - 规则判定用了 `filter.Settings()` 的原始值，其 `ProtectionEnabled` 恒为 false，而 `CheckHostRules` 只在保护开启时才匹配——队列因此对任何黑名单都不生效。现按 DNS 服务器同样的方式强制打开该标志。
  - 查询名直接取自 DNS 报文，带尾点（`ads.example.com.`），而规则里没有点，匹配必然失败。现按 `(*Server).filterDNSRequest` 的做法先去掉尾点，并新增 `TestQuestionHost` 锁住。
  - 队列的启停原先写在 `startSNIFilterLocked` 里，而 `syncSNIFilter` 在非强力模式下提前返回，于是默认拦截模式下根本没有消费者监听队列号。现拆出 `syncDNSQueueLocked`，只由 `sni_filter.dns_queue_num` 决定，与拦截模式无关。
- **队列应答改为复用 DNS 服务器的逻辑**：新增 `(*Server).NewMsgBlocked`，队列不再自己拼空应答，而是用 `genDNSFilterMessage` 按当前拦截模式（默认 / Null IP / 自定义 IP / NXDOMAIN / REFUSED / 强力）产出应答，并带上 SOA，客户端负缓存行为与走重定向的 v4 一致。
- **队列拦下的查询现在写进查询日志与统计**：`DNSQueue` 接收 `querylog.QueryLog` 与 `stats.Interface`，命中规则时写入与 DNS 服务器同样的条目，界面里不再是一片黑盒。
- **TCP 应答的序号算错**：伪造的响应把「查询 payload 长度 + 查询序号」当成自己的 seq、ack 只加 1，客户端会丢弃该段，TCP 上的拦截等于没做。现按 RFC 9293 改为「seq = 客户端的 ack、ack = 查询序号 + 查询占用字节」，与 `resetSegment` 的算法一致。
- **UDP 校验和的伪首部长度只取低 8 位**：应答超过 255 字节（带 SOA 或 Null IP 记录时必然如此）校验和即错，客户端整包丢弃。改为完整 16 位（IPv4）/ 32 位（IPv6），并新增 `TestBuildDNSDatagramChecksumLargePayload`。
- **v6 的 `strip_ech` 形同虚设**：剥离只发生在上游应答经过 AdGuard Home 时，而队列只截出站查询，应答根本不回来。现在 `dns.strip_ech` 打开时，队列把 `HTTPS` 与 `SVCB` 查询回答成空，客户端退回 A/AAAA 并给出明文 SNI；这类查询不计入「已拦截」统计。
- **`stripECH` 漏掉 SVCB 记录**：原先只匹配 `*dns.HTTPS`，而上游可能回纯 `*dns.SVCB`（同一参数、不同类型）。两种都处理。
- **NFQUEUE 在洪水下静默掉线**：`recvmsg` 返回 `ENOBUFS` 被判为致命错误，收包循环退出，队列从此无人应答（配 `--queue-bypass` 则静默放行）。现把 `ENOBUFS` 归入可恢复错误；同时给两个队列 socket 设 4 MiB 接收缓冲与 `NETLINK_NO_ENOBUFS`，从源头减少丢包（同一洪水下实测丢包从 56% 降到 0）。
- **verdict 写超时会让队列彻底卡死**：`SetVerdict` 超过 `queueWriteTimeout` 时处理函数返回 1，收包循环退出，包留在队列里无人裁决，本机所有 DNS 查询一起超时且不自愈。现改为只丢该包继续收，并把写超时从 20 ms 提到 100 ms。
- 同步上游修复：关停死锁（`access` 改原子指针）、端口被占用时 panic、查询日志分页 panic、老式重写规则的点号、`--check-config` 首次运行、反向代理下的缓存行为、客户端数据竞争、首次关停后不再自循环，以及 `upstream.Exchange` 增加 `context` 参数。

### 依赖与工具链

- **依赖对齐上游 `v1.1.0-b.1`**：38 个落后依赖全部升到该版本（`dnsproxy` v0.86.0、`quic-go` v0.65.0、OpenTelemetry 1.47/0.72、`x/crypto` 0.59、`x/net` 0.63、`x/sys` 0.50、`x/tools` 0.53、OpenAI 与 Anthropic 客户端等），`go` 指令升到 1.27.4，`Makefile` 的 `GOTOOLCHAIN` 同步。
- `dnsproxy` 0.86 移除了 `fastip` 包，`FastestTimeout` 的默认值改为本地常量 1 秒，与上游一致。
- 新增 `dns.strip_ech` 的 WebUI 开关（设置 → DNS 设置），对应接口字段 `strip_ech`，拨动即生效、无需重启。
- 新增 `TestQuestionHost`、`TestBuildDNSDatagramChecksumLargePayload`、`TestDNSQueueHandlePacketVerdictError`，并扩充 `TestIsRecoverableQueueError` 覆盖 `ENOBUFS`。
## v2026-09-24

### 移除

- 「加密设置」选项卡及其功能：页面、路由、状态管理与 HTTP 调用。
- 查询日志筛选里的「已阻止的服务」「拦截的威胁」「被家长控制阻止」「安全搜索」。
- 首页的被拦截的恶意/钓鱼网站、被拦截的成人网站、强制安全搜索三个卡片，以及客户端排行。
- 「安全搜索」功能本身：前端代码、各搜索引擎规则文件、HTTP API。
- 「已阻止的服务」功能本身：服务清单、服务图标接口，以及客户端与统计里的相关字段。
- 查询日志「放行 / 拦截」按钮旁的「仅对此客户端拦截」「仅解除对此客户端的拦截」「不允许这个客户端」「添加为持久客户端」。
- 随上述功能一起失效的语言键。

### 变更

- 发布说明改为中文优先。
- 语言只保留 English、简体中文、繁體中文。

## v2026-09-23

本 mod 的首个版本。

### 变更

- 常规设置只保留日志配置与统计配置。
- DNS 设置删除「访问设置」，「拦截模式」只保留默认选项。
- 删除「已阻止的服务」「设置指导」「DHCP」选项卡及其页面，以及页面背后的前端代码。
- 首页不再显示被拦截的威胁、被拦截的成人网站、安全搜索与客户端排行。
- 页脚删除主页、隐私政策、问题反馈链接。
- 版本号改为日期格式，例如 `v2026-09-23`。
- 关闭在线更新检查，因为 AdGuard 的更新服务器只提供官方构建。

### 移除

- 除 Linux 以外其它操作系统的代码与构建配置。
- Snapcraft 与 Docker 构建及其脚本。
- 新版前端，以及未完成的 next API。
