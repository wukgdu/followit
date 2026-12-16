# followit（中文说明）

[English](README.md) | [简体中文](README.zh-CN.md)

> 英文文档 [README.md](README.md) 为主；本文件提供简要中文说明。

**Follow the path — 纯 Go 实现的 traceroute 与 MTR 工具。**

`followit` 既是可嵌入的 Go 库，也是带终端 TUI（Bubble Tea v2）的 CLI。
它直接通过 raw socket 发送和接收 ICMP、UDP、TCP 探测包，不调用系统
`ping`/`traceroute`/`mtr`，默认也不发起任何第三方网络请求。

## 特性

- 公开根包 `github.com/wukgdu/followit`：`Trace`、`TraceStream`、`MTR`、
  `MTRStream`、`MTRMonitor`、`FormatTrace`、`FormatMTR`、`FormatMTRString`。
- 协议：ICMP/ICMPv6、UDP、TCP；IPv4 与 IPv6；多目标、多 TTL 并发（全局
  `Parallel` 限制）以及 `Sequential` 逐跳顺序模式。
- 精确回包归属：共享 raw ICMP 接收器；ICMP 使用随机 Echo ID + 在途唯一
  key/seq + payload magic；UDP 使用全局唯一目的端口并校验引用目的 IP；
  TCP 每个探测绑定唯一本地源端口并按 `(源端口, 目的端口, 目标 IP)` 匹配。
- MTR 第一轮调度完整 TTL 范围，一旦发现目标，同一 cycle 内会跳过/取消更高
  TTL 的未发与在途探测（类似 Trace 的 reached TTL 截断）；后续轮只探测已发现
  路径，保证每跳 `Sent` 一致并减少触发路由 ICMP 限速的突发；统计含
  Sent/Recv/Loss%/Last/Avg/Best/Worst/StDev 与多响应者。
- 可选反向 DNS：**默认关闭**（关闭时不发任何 PTR 查询）；开启后异步查询、
  缓存合并（singleflight），不阻塞探测主路径。
- CLI 基于标准库 `flag`：`trace`（默认）、`mtr`（`--report`/`--stream`/`--tui`）、
  `version`、`help`；退出码 0/1/2；明确报错 `flags must precede targets`。
- TUI：单目标 MTR 实时界面，按键 `q`/`Ctrl+C` 退出、`p`/空格 暂停恢复、
  `r` 重置统计从 cycle 1 开始、`n` 切换 hostname/IP。

## 权限

v1 仅使用 raw ICMP socket：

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
  sudo /path/to/followit 1.1.1.1
  # 或者在二进制所在目录下：
  sudo ./followit 1.1.1.1
  ```
  或者把它软链接到 `sudo` 信任的目录（例如 `/usr/local/bin`；可通过
  `sudo grep -E '^[[:space:]]*Defaults.*secure_path' /etc/sudoers /etc/sudoers.d/* 2>/dev/null`
  或 `sudo visudo` 查看）：
  ```bash
  sudo ln -s /path/to/followit /usr/local/bin/followit
  sudo followit 1.1.1.1
  ```
- macOS：`sudo`
- Windows：管理员终端（实验性，未在本项目环境实测）

无权限时库返回包装了 `ErrPermission` 的错误，CLI 打印 `sudo`/`setcap`
提示并以退出码 `1` 结束。

## CLI 示例

参数必须写在目标之前（以 `-` 开头的目标可用 `--` 结束 flag 解析）：

```bash
sudo followit 1.1.1.1
sudo followit trace -p udp 8.8.8.8 1.1.1.1
sudo followit trace -p tcp --port 443 example.com
sudo followit trace -6 2606:4700:4700::1111
sudo followit mtr 1.1.1.1                    # TTY 单目标默认进入 TUI
sudo followit mtr --report -c 10 1.1.1.1 8.8.8.8
sudo followit mtr --stream -c 5 1.1.1.1
sudo followit --rdns example.com             # 开启反向 DNS
```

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
  可用 `GORELEASER=/path/to/goreleaser` 指定路径。


`make test-integration` 运行 `scripts/integration.sh`：在实验网络命名空间内
关闭 `icmp_ratelimit` 避免限速干扰，验证 ICMP/UDP/TCP 的 IPv4/IPv6 两跳
路径、20 次并发 TCP 不丢首跳、MTR 各跳 `Sent` 一致；无权限时自动 skip。
