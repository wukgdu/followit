# followit（中文说明）

[English](README.md) | [简体中文](README.zh-CN.md)

> 英文文档 [README.md](README.md) 为主；本文件提供简要中文说明。

**Follow the path — 纯 Go 实现的 traceroute、MTR、ping 与 PMTU 工具。**

[![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-success)](README.md#limitations-and-notes)

![followit 终端演示：trace --report、trace --stream、trace --tui、MTR report、ping 与 MTR TUI](assets/demo.gif)

*示意图：`trace --report`、`trace --stream`、`trace --tui`、`mtr --report`、
`ping` 与 MTR TUI 交互（终端输出为示意）。*

`followit` 既是可嵌入的 Go 库，也是带终端 TUI（Bubble Tea v2）的 CLI。
它直接通过 raw socket 发送和接收 ICMP、UDP、TCP 探测包，不调用系统
`ping`/`traceroute`/`mtr`，默认也不发起任何第三方网络请求。

## 亮点

- **一个二进制搞定 trace、ping、MTR 和 PMTU**：经典 traceroute 输出、逐跳实时
  streaming、ICMP/ICMPv6 ping、MTR report/stream、路径 MTU 发现，以及 trace
  和 MTR 的全屏交互 TUI。
- **结构化 JSON 输出**：trace/MTR/ping/PMTU 支持 schema=1 的 `--json` 报告、
  `--stream --json` NDJSON/JSONL 流和 `--output FILE` 输出文件。
- **纯 Go 实现，不依赖外部命令**：直接走 raw socket，不调用系统
  `ping`/`traceroute`/`tracert`/`mtr`，无 cgo。
- **ICMP、UDP、TCP 与 IPv4/IPv6 全覆盖**：`-p` 选协议、`-4`/`-6` 指定地址族，
  一条命令可同时探测多个目标。
- **并发探测，精确归属回包**：共享 raw ICMP 接收器，支持多目标/多 TTL 并发，
  按协议精确匹配每个 probe；需要传统逐跳顺序模式时可用 `--sequential`。
- **实时流式输出，对脚本友好**：`trace --stream` 和 `mtr --stream` 在每跳或
  每轮完成时立即输出；严格参数校验与 `0`/`1`/`2` 退出码方便自动化。
- **内置交互 TUI**：`trace --tui` 和 `followit mtr` 提供实时表格、响应者详情、
  暂停/重置以及可选 rDNS 切换（Bubble Tea v2）。
- **MPLS 标签栈显示（CLI opt-in）**：底层始终解析 RFC 4884 / RFC 4950 扩展，
  库调用始终可在 `Probe.MPLS` / `HopStats.MPLS` 得到标签栈；CLI 的
  `--show-mpls` 仅控制是否在 trace/MTR 文本及 TUI 选中跳详情中显示
  `Label=<n> TC=<n> S=<0|1> TTL=<n>`（最外层标签在前），默认不显示。
- **可嵌入的 Go 库**：`Trace`、`TraceStream`、`TraceStreamReliable`、`Ping`、
  `MTR`、`MTRStream`、`MTRMonitor` 与文本格式化函数；核心包仅依赖标准库、
  `golang.org/x/net` 和 `golang.org/x/sys`。
- **隐私优先**：无遥测、无更新检查、无配置文件、不发起第三方 HTTP 请求；
  默认关闭反向 DNS，只有显式传入 `--rdns`/`ResolveRDNS` 才查询。
- **跨平台**：Linux 为主力完整测试平台，macOS 需 `sudo`，Windows 10+ 可构建并
  有 loopback/CI 覆盖（部分行为仍属实验性，见平台支持矩阵）；项目要求的
  Go 1.26+ 工具链不支持 Windows 7/8。

## 特性细节

- 公开根包 `github.com/wukgdu/followit`：`Trace`、`TraceStream`、
  `TraceStreamReliable`、`Ping`、`MTR`、`MTRStream`、`MTRMonitor`、
  `FormatTrace`、`FormatTraceHop`、`FormatMTR`、`FormatMTRString`。
- CLI 新增 `followit ping [flags] <target>`：ICMP/ICMPv6 Echo，单目标，默认
  持续发送直到中断，`-c` 指定次数、`-i` 设置间隔（最小 1ms）、`-w` 设置单次
  超时，输出每次回复/超时和最终统计（丢包率、min/avg/max RTT）；
  `--max-in-flight`（默认 32）限制并发在途 probe，达到上限时背压等待已有
  probe 完成，不丢请求也不无限并发；`--sequential` 会等待上一次 probe 回复
  或超时后再等待间隔发送下一次（同时最多 1 个在途 probe）；Linux/macOS/
  Windows 的回复行包含回包 TTL / IPv6 Hop Limit（`ttl=N`），TTL 采集为
  best-effort：若系统/沙箱拒绝 TTL/Hop Limit socket 选项或控制消息读取失败，
  raw socket 仍可打开并继续工作（TTL=0，省略 `ttl=`）；仅接受 Ping
  flags（不支持 trace/mtr 的 `-p`、`-m`、`--rdns` 等参数）。高危/背压参数
  （间隔 <10ms，或非 sequential 下间隔 <100ms 且 `timeout/interval` 超过
  `--max-in-flight`）在 TTY 下会先警告并要求 `Continue? [y/N]` 二次确认，拒绝
  则不发包并以退出码 1 结束；仅单包（`-c 1`）豁免，多包仍按发送间隔判定
  （如 `-c 100 -i 1ms` 会提示），仅降低 `--max-in-flight` 不会因背压误触发
  确认；非 TTY 运行必须显式传 `--yes`，否则退出码 2；库示例见
  `examples/ping/main.go`。
- Trace 支持 `--stream`（单目标）：按 TTL 升序，每跳探测完成后输出一行，
  该跳的多次 probe（host/RTT、`*`、`!E`）放在同一行（高 TTL 先返回会等待低
  TTL，不会乱序）；头部在目标解析后输出并包含解析后的 `(IP)`（与
  `FormatTrace` 一致，格式为 `followit trace  target (ip)  protocol: icmp  max-hops: 30  probes: 3`），`Ctrl+C` 中断时优雅停止、不打印取消错误（退出码 0）；
  `--report` 在全部探测结束后输出经典按跳合并格式（非 TTY/多目标默认）。
  开启 `--rdns`/`ResolveRDNS` 的 stream 会在发送该 probe/hop 事件前等待对应
  响应者有界 PTR 查询完成，使流式 hostname 与最终结果一致；非 stream 的
  `Trace` 仍在末尾异步回填 hostname。并发模式会在等待前释放 probe 信号量；
  但 `--sequential --rdns --stream` 下该等待发生在顺序循环内，每个新响应者的
  PTR 查询最多会把下一跳探测推迟解析器超时时间（2s）。失败查询会等待 resolver
  返回或该超时到期；其负结果随后被缓存（30s），同一响应者的后续探测不再等待。
- Trace 支持 `--tui`（TTY 单目标默认模式，也可显式指定；不能与
  `--report`/`--stream` 同用）：全屏交互界面，标题包含目标名、解析后的 IP、
  协议、最大跳数、probe 数和实时状态
  （`followit trace  target (ip)  protocol: icmp  max-hops: 30  probes: 3  state: running`）；
  初始只显示第一跳，随着高 TTL
  probe 完成逐步增加行；probe 到达即填入对应 TTL/query 单元格（高 TTL 先到无需
  等待低 TTL）；到达目标后隐藏高于目标 TTL 的行，表格收缩到实际路径长度。
  支持 `↑`/`↓` 或 `j`/`k` 选择跳、`n` 切换 hostname/IP、`m` 切换选中跳详情中
  的 MPLS 显示（初始状态跟随 `--show-mpls`）、`q`/`Ctrl+C` 退出；pending 显示
  `...`、超时 `*`、错误 `!E`。选中跳的 probe 详情显示在表格下方，
  表格视口跟随选中跳滚动，可用 `↑`/`↓`/`j`/`k` 翻页；完成后 TUI 保持打开，
  按 `q`/`Ctrl+C` 退出后保留最终界面。
- 新增 `followit pmtu [flags] <target>`：通过 DF 探测二分发现路径 MTU（最终 payload 会再确认探测一次，超时标记疑似黑洞；CLI 默认
  UDP，库零值默认 ICMP），`--per-hop` 从本地出口接口 MTU（可获取时；阶段 B 也以此为
  初始上界，否则以端到端路径 MTU 为起点）出发按当前已知 PMTU 逐 TTL 探测，MTU 变小时
  同步更新结果 MTU/payload（逐跳报告只能降低、不会把顶层 MTU 抬高到二分验证值之上；逐跳表中的 `MTU` 显示各跳当前路径 MTU）、调整探测包并重试当前跳；`--bottleneck` 为旧的固定超大包
  瓶颈扫描（两者互斥）；区分本地
  `EMSGSIZE`、路由器 Frag Needed/Packet Too Big 与超时黑洞，IPv6 PTB <1280 按
  1280 处理；支持 `--json`/`--output`/`--stream`，发现 MTU 返回 0，无法确定返回 1。
- JSON 导出：`WriteTraceJSON`/`WriteMTRJSON`/`WritePingJSON`/`WritePMTUJSON`
  及有状态 `NDJSONEncoder`（NDJSON/JSONL 流）；trace/MTR/ping/PMTU 均支持 `--json`/`--output`，
  report 文件原子替换（保留已有文件权限并在 rename 前 fsync）、stream 文件和 ping 文本 `--output` 增量写入（无限 ping 内存有界）；根包 `followit.Version` 作为统一
  版本来源。
- 协议：ICMP/ICMPv6、UDP、TCP；IPv4 与 IPv6；多目标、多 TTL 并发（全局
  `Parallel` 限制）以及 `Sequential` 逐跳顺序模式。
- 精确回包归属：共享 raw ICMP 接收器；ICMP 使用随机 Echo ID + 每 engine 随机
  起始值的单调递增 32 位 key/seq + 每 engine 随机 4 字节 payload token；
  Echo Reply 只接受响应源 IP 严格等于已解析目标 IP 的回包（多宿主目标从另一
  接口地址回复时可能显示超时）；UDP 绑定独立本地源端口，等待期间保持 socket
  打开，并按 `(引用源端口, 引用目的端口, 引用目标 IP)` 匹配；TCP 先对 socket
  做 `bind(port=0)`，通过 `getsockname` 读取内核分配的实际本地源端口，按
  `(源端口, 目的端口, 目标 IP)` 注册 pending 后再开始 connect。Unix/macOS 在
  `net.Dialer.Control` 中完成绑定并使用 Go 的非阻塞 connect/poll；Go Dialer 在
  Control 返回与实际 connect 之间没有可用 hook，因此 TCP 发送时间戳在 Control
  末尾记录（尽力贴近实际 connect）；Windows 因 Go ConnectEx 路径会重新 bind 已
  绑定 socket，改用自建 overlapped winsock socket，在 `bind(port=0)` 后调用
  overlapped `ConnectEx`，并在调用前一刻记录时间戳；取消时使用 `CancelIoEx`
  并等待操作完成后再由所属 goroutine 关闭 socket，避免另一协程在 connect 期间
  调用 `closesocket`。ICMP/UDP 均在 `WriteTo`/`Write` 前一刻 `MarkSent`，避免
  把额外准备时间计入 RTT。`EADDRINUSE`、Windows `WSAEACCES`/保留端口范围或
  engine 端口冲突会换新 socket 重试（最多 32 次）。
- raw ICMP 读循环：timeout 忽略；临时/可重试读错误（timeout、`EINTR`、
  `EAGAIN`、`ENOBUFS`、`ENOMEM`、`EMSGSIZE` 等）做有界指数退避重试，不因一次
  抖动永久退出。致命错误或重试耗尽时标记该地址族失败，唤醒在途 probe 并拒绝
  后续 probe（错误包装 `ErrReadFailed`），关闭 raw socket；MTR 会话以
  `MTRReport.Err` / 最终快照 `Err` 终止而不是静默超时或只记丢包；Trace 将其
  写入 `TraceResult.Err`（以及流事件的 `EventTargetDone.Err`）；Ping 收到该
  致命错误后停止调度新 probe 并写入 `PingResult.Err`，同时保留 probe/reply
  级别的错误信息。
- MTR 第一轮调度完整 TTL 范围，一旦发现目标，同一 cycle 内会跳过/取消更高
  TTL 的未发与在途探测（类似 Trace 的 reached TTL 截断）；后续轮只探测已发现
  路径，保证每跳 `Sent` 一致并减少触发路由 ICMP 限速的突发；统计含
  Sent/Recv/Loss%/Last/Avg/Best/Worst/StDev 与多响应者。**路径变化自动处理**：
  路径变短时若更低 TTL 到达目标会自动收缩；若当前目标 TTL 连续
  N 个 cycle（默认 `RediscoveryThreshold=3`，可配置
  `MTROptions.RediscoveryThreshold` 或 `mtr --rediscovery-threshold`，范围
  1..100）完全没有 destination 响应，下一轮会临时探测完整
  `FirstHop..MaxHops` 重新发现（该临时发现扫描不计入正常 cycle 或统计）；扫描开始时 `MTRStream`/`MTRMonitor`
  会发送一个 `MTRSnapshot.Rediscovering=true` 的临时状态快照（`Report == nil`，
  不计为 cycle），`mtr --stream` 输出
  `Rediscovering path after destination loss...`，MTR TUI 保留上一轮表格并显示
  相同状态。确认目标移到更高 TTL（路径变长）
  时自动重置统计并从 cycle 1 重新开始，保持新路径各跳 `Sent` 一致；确认仍在
  原/更低 TTL 时保留现有统计。连续 N 轮目标失联会触发一次全范围扫描（包括暂时
  丢包）；计数在出现目标响应、扫描完成或 reset 后清零，持续静默时每 N 轮最多扫描
  一次；`r` / `MTRMonitor.Reset` 仍可手动清空统计与路径状态。
- 可选反向 DNS：**默认关闭**（关闭时不发任何 PTR 查询）；开启后异步查询、
  缓存合并（singleflight），不阻塞探测主路径。
- CLI 基于标准库 `flag`：`ping`、`trace`（默认）、`mtr`（`--report`/`--stream`/`--tui`）、
  `version`、`help`；退出码 0/1/2；明确报错 `flags must precede targets`。
- 参数严格校验：库层 `Options`/`MTROptions` 零值字段选默认，负值/越界值返回
  `ErrInvalidArg`；CLI 显式传入负数、0 或越界值（如 `-m -5`、`-q -1`、
  `--parallel -1`、`-P -1`、`-f 0`、`-i 0`、`-w 0`、`--payload-size 0`）为用法错误
  （退出码 2），不再静默回落默认值；`-q` 上限 100，`--payload-size` 范围
  8..65507（IPv4/默认），显式 `-6`/IPv6 时校验上限为 65527（库层同样返回
  `ErrInvalidArg`）；65527 是不含扩展头时的协议上限，IPv6 源分片会额外增加
  8 字节 Fragment 头（最多约 65519 字节数据），路径 MTU 或平台限制还可能让
  校验范围内的值仍然返回 `EMSGSIZE`；`-f` 大于 `-m` 也返回用法错误；`ping -c 0` 与
  `mtr -c 0` 仍按文档表示持续运行。
- TUI：单目标 MTR 实时界面，按键 `q`/`Ctrl+C` 退出、`p`/空格 暂停恢复、
  `r` 重置统计从 cycle 1 开始（清除已发现路径上限和重发现计数；路径变长也会在连续 N 轮目标失联
  后自动重新发现）、`n` 切换 hostname/IP、`m` 切换选中跳详情中的 MPLS 显示、
  `↑`/`↓` 或 `j`/`k` 选择跳。多响应者 Host 列显示 `primary +N`，所选跳的完整 Host 列表显示在
  表格下方并按终端宽度换行；窄终端会收缩 Host 列以保留统计列。hop 超过终端
  高度时表格变为视口滚动，选中行始终可见，标题/footer/选中跳详情保留。退出
  全屏后会在普通屏幕重新打印最后一次 TUI 界面（最后 `viewString`），结果会
  保留在终端回滚中。

`TraceStream` 与 `TraceStreamReliable`：两者事件类型相同（
`EventTargetResolved`/`EventProbe`/`EventHop`/`EventTargetDone`/`EventDone`）。
`ctx` 有效期间两者都会送达关键事件 `EventTargetResolved`/`EventTargetDone`/
`EventDone`（`EventTargetResolved` 在该目标的 probe 之前发送并携带解析后的
`Addr`；解析失败时不发送）；正常完成时应读取 channel 直到关闭。若 `ctx` 被取消
且消费者停止读取，阻塞的发送会被放弃，因此 channel 仍会关闭、raw socket 仍会
释放。区别在于进度事件（`EventProbe`/`EventHop`）：`TraceStream` 非阻塞发送，
channel 满时可能丢弃；`TraceStreamReliable` 阻塞发送直到被消费或 `ctx` 取消，
正常运行时不会丢（`trace --stream` 使用，调用方需持续读取直到 channel 关闭）。
完整示例见 `examples/stream/main.go`。

- ICMP 差错匹配熵：Time Exceeded / Destination Unreachable 只引用原包 IP 头和
  传输层前 8 字节，因此 ICMP 探测的差错匹配只能依赖引用的 16-bit 随机 Echo ID
  和顺序 sequence，不能校验 payload 里的 32-bit key/token。离线攻击者猜中 ID
  和 seq 后可注入虚假 hop，属于经典 traceroute 同级边界，不能当作认证机制；
  UDP/TCP 依赖引用五元组（源端口由内核分配）匹配。
- 多实例并发说明：每次 `Trace`/`MTR` 调用都有独立 engine、UDP 端口分配器和
raw ICMP 接收器，没有跨进程共享端口池/协调器。同进程并发调用或多个
followit 进程可同时运行，通过随机 ICMP ID/key/token、UDP 本地源端口 +
四元组匹配，以及 TCP 由内核通过 `bind(port=0)` + `getsockname` 分配的源端口
和绑定失败/隔离冲突重试区分回包。限制：TCP 源端口与系统其他应用共享
ephemeral 池，极端本机负载下仍可能出现绑定冲突/重试或临时端口耗尽；最多重试
32 次，连续失败则该探测报错；最近释放的 TCP 端口按 engine 隔离，若内核立即
重新分配该端口会触发额外重试；每个在途 UDP 探测会占用一个本地临时源端口；
极端并发或较长超时下，每引擎隔离可能耗尽 UDP 目的端口池；16 位随机 ICMP Echo
ID 在极多并发进程下仍有理论碰撞概率，但同时还有每 engine 随机 32 位 payload
token 与 key/seq 校验兜底。并发 trace 会为每个目标预启动最多
`(MaxHops-FirstHop+1) × Queries` 个 goroutine（`Queries` 上限 100），多目标时
总量随目标数增长，但实际在途探测仍受 `Parallel` 限制。

**NAT/中间盒对 ICMP 引用头的改写**：UDP 探测按引用包中的
`(源端口, 目的端口, 目标 IP)` 元组匹配回包，这假设 NAT/连接跟踪设备在 ICMP
错误到达本地 raw ICMP socket 前，会按 RFC 5508 一类行为同步转换内嵌原始
IP/UDP 头（且不改写目的端口）。常见 Linux conntrack、家用路由器和云 NAT 会
这样做；若遇到只改外层 ICMP 目标地址、或不还原引用 UDP 源端口的异常
NAT/负载均衡器，真实的 Time Exceeded / Port Unreachable 会因 tuple 不匹配
而被忽略（fail-closed）：表现为相关跳超时/丢包增加，但不会误匹配到其他
probe。TCP 中间跳 TimeExceeded 匹配同样依赖引用 TCP 源端口（目标到达由
connect 成功/RST 判断，不受此影响）。排查这类中间盒环境时，建议对比 ICMP
模式/直连路径，避免把额外超时直接归因于远端路径丢包。

## 权限

v1 的探测后端仅使用 raw ICMP socket（不支持无特权 ping socket 或
`IP_RECVERR` 后端）；探测协议支持 ICMP/ICMPv6、UDP 和 TCP。需要以下权限之一：

- Linux：root（`sudo`）或 `sudo setcap cap_net_raw+ep <followit路径>`。
  请把下面示例中的 `/path/to/followit` 替换为你实际安装、解压或编译出的
  二进制路径。`command -v followit` 只有在 `followit` 已经在 `PATH` 中时才会
  输出路径；否则请直接写路径，或者在二进制所在目录下使用 `./followit`：
  ```bash
  # followit 已在 PATH 中时：
  sudo setcap cap_net_raw+ep "$(command -v followit)"
  # 或者直接指定路径：
  sudo setcap cap_net_raw+ep /path/to/followit
  sudo setcap cap_net_raw+ep ./followit
  ```

  注意：`sudo` 查找不带路径的命令名时使用的是 `/etc/sudoers`
  （以及 `/etc/sudoers.d/`）中的 `secure_path`，而不是你当前 shell 的 `PATH`。
  如果 `followit` 放在不在 `secure_path` 中的目录（例如 `~/bin`、`~/go/bin`、
  压缩包解压目录或本地编译目录），直接运行 `followit ...` 可以，但
  `sudo followit ...` 可能报 `command not found`。可以改用绝对路径：
  ```bash
  sudo /path/to/followit 8.8.8.8
  # 或者在二进制所在目录下：
  sudo ./followit 8.8.8.8
  ```
  或者把它软链接到 `sudo` 信任的目录（例如 `/usr/local/bin`；可通过
  `sudo grep -E '^[[:space:]]*Defaults.*secure_path' /etc/sudoers /etc/sudoers.d/* 2>/dev/null`
  或 `sudo visudo` 查看）：
  ```bash
  sudo ln -s /path/to/followit /usr/local/bin/followit
  sudo followit 8.8.8.8
  ```
- macOS：`sudo`（CI loopback 真实 socket 集成测试已通过）
- Windows 10 及以上：管理员终端（实验性：CI loopback ICMP/TCP 已通过；Windows
  job 还包含外部目标 `8.8.8.8` 的完整路径步骤，但在 GitHub 托管 runner 上会
  自动 skip，因为 Azure 虚拟机阻断入站 ICMP。UDP loopback 仍因本地生成的
  ICMP Port Unreachable 未投递到 raw ICMP socket 而跳过；项目要求的 Go 1.26+
  工具链不支持 Windows 7/8）

无权限时库返回包装了 `ErrPermission` 的错误，CLI 打印 `sudo`/`setcap`
提示并以退出码 `1` 结束。

平台说明：Linux 为主力完整测试平台（含 CI loopback 与 2-hop netns）；Linux 和
Windows 另有 opt-in 外部完整路径 Trace/MTR 测试，但 GitHub 托管 runner 的
Azure 虚拟机会阻断入站 ICMP，因此会自动 skip，可在本地或 self-hosted runner
运行。macOS 需 `sudo` 支持；Windows 支持面向 **Windows 10 及以上**，因为项目
要求的 Go 1.26+ 工具链已不再支持 Windows 7/8。

## CLI 示例

参数必须写在目标之前（以 `-` 开头的目标可用 `--` 结束 flag 解析）：

```bash
sudo followit ping -c 4 www.baidu.com       # ICMP ping，4 次
sudo followit ping -c 4 -i 1s 8.8.8.8
sudo followit ping -c 4 --max-in-flight 8 8.8.8.8
sudo followit ping -c 4 --json 8.8.8.8       # 结束输出一份 JSON 汇总
sudo followit 8.8.8.8                        # TTY 单目标默认进入 trace TUI
sudo followit trace --report 8.8.8.8         # 等待全部探测结束后输出 grouped report
sudo followit trace --report --show-mpls 8.8.8.8 # report + 显示 MPLS 标签栈（默认关闭）
sudo followit trace --report -p udp 8.8.8.8 8.8.4.4
sudo followit trace -p tcp --port 443 example.com
sudo followit trace -6 2606:4700:4700::1111
sudo followit trace --stream www.baidu.com   # 按 TTL 顺序每跳输出一行
sudo followit trace --tui www.baidu.com      # 显式 TUI（TTY 单目标默认即 TUI）
sudo followit trace --report --json 8.8.8.8  # JSON 报告（--json 强制 report）
sudo followit pmtu 8.8.8.8                   # 路径 MTU 发现（CLI 默认 UDP）
sudo followit pmtu --per-hop 8.8.8.8         # 从本地 MTU 出发逐 TTL 按当前 PMTU 探测并重试
sudo followit pmtu --bottleneck 8.8.8.8      # 旧的固定超大包瓶颈扫描
sudo followit pmtu --stream --json 8.8.8.8   # PMTU 进度 NDJSON/JSONL
sudo followit mtr 8.8.8.8                    # TTY 单目标默认进入 TUI
sudo followit mtr --report -c 10 8.8.8.8 8.8.4.4
sudo followit mtr --stream -c 5 8.8.8.8
sudo followit --rdns example.com             # 开启反向 DNS
```

trace 模式选择：TTY 上单目标且未显式指定模式时默认进入 TUI；非 TTY、管道、
文件、CI 和多目标默认使用 `--report` 输出。`--report` / `--stream` / `--tui`
互斥；`--stream` 只支持单目标，`--tui` 要求 TTY 且单目标，否则退出码 2。
`--json` 不带 `--stream` 时强制 report，`--output` 同样用于 report 输出；
`--json --tui`/`--output --tui` 为用法错误。JSON 输出 schema=1，空集合为
`[]`/`{}`，`--stream --json` 每行一个事件信封并带递增 `seq`；错误仍走 stderr，
目标级错误保留在 JSON 的 `err` 字段并返回退出码 1。`--json` 始终包含完整
MPLS（不受 `--show-mpls` 影响）。

所有命令的输出标题统一为 `followit <command>  target (ip)  ...`，字段使用
小写 `key: value` 并以两个空格分隔，例如
`followit trace  target (ip)  protocol: icmp  max-hops: 30  probes: 3`、
`followit mtr  target (ip)  protocol: icmp  cycles: 5`、
`followit ping  target (ip)  protocol: icmp  payload: 56 bytes`；TUI 标题末尾追加
`state: running|paused|done`。

`--show-mpls` 是 CLI 输出显示开关（默认 off），解析本身始终进行：ICMP/ICMPv6
Time Exceeded / Destination Unreachable 中 RFC 4884 扩展结构里的 RFC 4950
MPLS Label Stack Object（Class-Num 1、C-Type 1）会始终进入库的
`Probe.MPLS` / `HopStats.MPLS`，库格式化函数在字段非空时也会输出；支持
RFC 4884 长度字段（ICMPv4 按 32-bit word、ICMPv6 按 64-bit word）以及旧式
固定 128 字节 original datagram 布局，并校验扩展版本 2 与 checksum（全零
checksum 视为未发送）。每个标签以
`[MPLS: Label=<n> TC=<n> S=<0|1> TTL=<n>, ...]` 形式输出，顺序为从最外层标签
开始；同一栈里的多个条目是嵌套标签（各自有 MPLS TTL），不是多个 probe，最后
一条 `S=1` 表示栈底，前面 `S=0`。CLI 打开 `--show-mpls` 后，trace 在对应跳下
追加 `[MPLS: <响应者IP> ...]` 行，MTR 在每个响应者 IP 的跳行下使用同样格式；
TUI 选中跳详情也把 `[MPLS: <响应者IP> ...]` 单独显示在 probes/hosts 行下方。
关闭时仅在 CLI 显示副本中隐藏 MPLS，不改变库调用结果。

完整 flag 表、退出码、TUI 按键语义、库示例、隐私说明、平台矩阵和限制请
参阅英文 [README.md](README.md)。更新记录见 [CHANGELOG.md](CHANGELOG.md)，
许可见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。

## 开发与测试

```bash
go test -race ./...
go vet ./...
make test-integration   # Linux loopback + 2-hop netns（unshare -rn 或 root）
make release            # 本地发布脚本，产物在 dist/
make goreleaser         # 使用 GoReleaser 发布，产物在 dist/
```

- `make release` 保持不变：运行 `scripts/release.sh`，不依赖 GoReleaser，在 `dist/`
  生成与 `.goreleaser.yml` 相同布局的各平台归档和 `checksums.txt`（归档包含
  `LICENSE`、`README.md`、`README.zh-CN.md`、`CHANGELOG.md`、`NOTICE`；本地重新
  打包的归档字节/时间戳不保证与 GoReleaser 完全一致）。
- `make goreleaser` 运行 `goreleaser release --clean`，使用仓库根目录的
  `.goreleaser.yml`（`CGO_ENABLED=0`，linux/darwin amd64+arm64、windows/amd64，
  输出 `.tar.gz`/`.zip` 与 `checksums.txt` 到 `dist/`）。可追加参数，例如本地快照
  不发布：`make goreleaser GORELEASER_FLAGS="--snapshot"`。正式发布需要干净的
  git 工作区、已创建的版本 tag，并设置 `GITHUB_TOKEN`；未安装 GoReleaser 时
  可用 `GORELEASER=/path/to/goreleaser` 指定路径。本地想让 Release 正文使用
  `CHANGELOG.md` 对应版本内容：
  ```bash
  ./scripts/release-notes.sh v0.6.0 /tmp/followit-release-notes.md
  make goreleaser GORELEASER_FLAGS="--release-notes=/tmp/followit-release-notes.md"
  ```
- CI 只在 push 到 `main` 和 pull_request 时运行测试；推送 `v*` tag 触发独立的
  Release workflow（`.github/workflows/release.yml`），只执行发布 job，不重复跑
  测试套件。Release workflow 不会自行检查 CI 状态，因此应先 push `main`，等 CI
  通过后再 push 版本 tag：
  ```bash
  git push origin main
  # 等待该提交的 CI workflow 全部成功
  git tag -a v0.6.0 -m "followit v0.6.0"
  git push origin v0.6.0
  ```
  发布 job 在 `ubuntu-latest` 上用 GoReleaser v2 执行 `release --clean`，使用
  `go.mod` 中的 Go 版本、`fetch-depth: 0`、`contents: write` 权限和内置
  `GITHUB_TOKEN`，发布归档与 `checksums.txt` 到 GitHub Release。发布前运行
  `scripts/release-notes.sh "$GITHUB_REF_NAME" "$RUNNER_TEMP/followit-release-notes.md"`
  从 `CHANGELOG.md` 提取对应版本段落（如 `## [0.6.0]`），通过
  `--release-notes` 作为 GitHub Release 正文，替代 GoReleaser 默认的 git commit
  changelog；找不到对应版本或内容为空会让 release job 失败。


`make test-integration` 运行 `scripts/integration.sh`：在实验网络命名空间内
关闭 `icmp_ratelimit` 避免限速干扰，验证 ICMP/UDP/TCP 的 IPv4/IPv6 两跳
路径、20 次并发 TCP 不丢首跳、MTR 各跳 `Sent` 一致；无权限时自动 skip。

`TestLinuxIntegrationRemotePath`（`integration_remote_linux_test.go`）复用
`integration_remote_test.go` 的完整路径断言：对 ICMP/UDP/TCP 运行多跳 Trace
和 2-cycle MTR，要求出现中间响应跳并到达目标。workflow 会设置外部目标
`FOLLOWIT_LINUX_REMOTE_TARGET=8.8.8.8`，但测试在 GitHub 托管 runner 上会自动
skip，因为其 Azure 虚拟机阻断入站 ICMP，外部 Trace/MTR 收不到 ICMP 回包/错误
（见 [GitHub-hosted runners 文档](https://docs.github.com/en/actions/concepts/runners/github-hosted-runners)）。
可在本地或 self-hosted runner 上用 root/raw socket 权限运行；未设置环境变量时
自动 skip：

```bash
sudo env "PATH=$PATH" FOLLOWIT_LINUX_REMOTE_TARGET=8.8.8.8 \
  go test -tags integration -v -count=1 -timeout 300s \
  -run '^TestLinuxIntegrationRemotePath$' .
```

macOS job 也会用 `sudo` 运行真实 socket loopback 集成测试（ICMP/UDP/TCP
Trace、MTR、MTRStream 和同目标并发 Trace）：

```bash
sudo env "PATH=$PATH" go test -tags integration -v -count=1 -timeout 180s \
  -run '^TestIntegration(Loopback|ConcurrentTraces)' .
```

macOS 的 raw socket 需要 root；这些 loopback 测试已在 macOS CI runner 上通过。
本地若缺少权限或支持，测试会带 OS 错误信息 skip，而不是假通过。

Windows 真实 socket 集成测试位于 `integration_windows_test.go`（构建标签
`integration && windows`），由 `.github/workflows/ci.yml` 的 `windows` job
在 `windows-latest` 上自动运行；也可在 GitHub Actions 页面手动触发
`Actions -> CI -> Run workflow`。分两步：

1. **Loopback**：IPv4 loopback 的 ICMP/UDP/TCP Trace（并发和顺序）、MTR、可选
   IPv6 loopback，以及同目标并发两次 Trace。若 runner 未提权或系统不支持
   raw socket，测试会带 OS 错误信息 `t.Skip`；真实探测缺陷仍会失败。实测
   `windows-latest` 上 ICMP 和 TCP 的 loopback 测试通过；UDP 探测包已发送，
   但该 loopback 场景下本地生成的 ICMP Port Unreachable 未投递到 raw ICMP
   socket，因此 UDP loopback 子测试带明确信息 skip。
2. **完整路径（opt-in）**：`TestWindowsIntegrationRemotePath` 通过环境变量
   `FOLLOWIT_WINDOWS_REMOTE_TARGET`（workflow 设置为 `8.8.8.8`）指定外部 IP，
   对 ICMP/UDP/TCP 运行多跳 Trace 和 2-cycle MTR，检查至少一个中间响应跳以及
   目标可达。该测试在 GitHub 托管 runner 上会自动 skip，因为 Azure 虚拟机阻断
   入站 ICMP（见 [文档](https://docs.github.com/en/actions/concepts/runners/github-hosted-runners)）。
   可在本地或 self-hosted runner 设置该环境变量运行（未设置时自动 skip）。
   管理员终端复现：

```powershell
go test -tags integration -v -count=1 -timeout 180s -run '^TestWindowsIntegration(Loopback|PingTTL|IPv6Loopback|ConcurrentSameTarget)$' .
$env:FOLLOWIT_WINDOWS_REMOTE_TARGET = "8.8.8.8"
go test -tags integration -v -count=1 -timeout 300s -run '^TestWindowsIntegrationRemotePath$' .
```
