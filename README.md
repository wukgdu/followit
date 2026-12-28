# followit

[English](README.md) | [简体中文](README.zh-CN.md)

**Follow the path — traceroute, MTR & ping in pure Go.**

[![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-success)](README.md#limitations-and-notes)

![followit terminal demo: trace --report, trace --stream, trace --tui, MTR report, ping and MTR TUI](assets/demo.gif)

*Illustrative terminal output: `trace --report`, `trace --stream`, `trace --tui`,
`mtr --report`, `ping`, and interactive MTR TUI.*

`followit` is a pure-Go traceroute, MTR, ICMP ping and path-MTU discovery tool,
provided both as an embeddable Go library and as a CLI with a terminal UI (Bubble Tea v2). It sends
and receives ICMP, UDP and TCP probes directly through raw sockets — it never
executes system `ping`, `traceroute`, `tracert` or `mtr` commands, and never
makes third-party HTTP requests.

## Highlights

- **One binary for trace, ping and MTR**: classic traceroute output, live
  per-hop streaming, ICMP/ICMPv6 ping, MTR reports and streams, plus interactive
  full-screen TUIs for both trace and MTR, plus path-MTU discovery with `pmtu`.
- **Structured JSON output**: schema-versioned JSON reports and streamed NDJSON/JSONL
  for trace, MTR, ping and PMTU via `--json`/`--output`.
- **Pure Go, no external commands**: direct raw-socket probing with no
  `ping`/`traceroute`/`tracert`/`mtr` shell-outs and no cgo.
- **ICMP, UDP and TCP over IPv4 and IPv6**: choose the probe protocol with `-p`,
  force a family with `-4`/`-6`, and trace or monitor multiple targets in one
  command.
- **Fast concurrent probing, accurate matching**: shared raw ICMP receivers,
  concurrent multi-target/multi-TTL probing, and protocol-specific per-probe
  demultiplexing for ICMP, UDP and TCP (or use `--sequential` for classic
  hop-by-hop probing).
- **Live streaming and automation-friendly CLI**: `trace --stream` and
  `mtr --stream` emit results as hops or cycles complete, strict flag validation
  catches invalid values, and `0`/`1`/`2` exit codes make scripts predictable.
- **Interactive TUIs built in**: `trace --tui` and `followit mtr` show live
  tables, responder details, pause/reset controls and optional rDNS toggling
  (Bubble Tea v2).
- **Embeddable Go library**: `Trace`, `TraceStream`, `TraceStreamReliable`,
  `Ping`, `MTR`, `MTRStream`, `MTRMonitor` and text formatters. Core packages
  depend only on the standard library plus `golang.org/x/net` and
  `golang.org/x/sys`.
- **Privacy-first**: no telemetry, no update checks, no config files and no
  third-party HTTP requests; reverse DNS stays off unless `--rdns`/`ResolveRDNS`
  is enabled.
- **Cross-platform**: Linux is the primary tested platform, macOS is supported
  with `sudo`, and Windows 10+ builds with loopback/CI coverage (Windows support
  remains experimental in places; see the platform matrix below). Windows 7/8
  are not supported by the required Go 1.26+ toolchain.

## Installation

Install with Go (Go 1.26 or newer; the exact minimum is in `go.mod`). The
required Go 1.26+ toolchain supports Windows 10 or later; Windows 7/8 are not
supported.

```bash
go install github.com/wukgdu/followit/cmd/followit@latest
```

Or build from a checkout:

```bash
git clone https://github.com/wukgdu/followit.git
cd followit
go build -o followit ./cmd/followit
```

## Permissions

`followit` v1 uses only raw ICMP sockets as its probing backend (no
unprivileged ping sockets or `IP_RECVERR` backend); probe protocols are
ICMP/ICMPv6, UDP and TCP. You need one of:

- **Linux**: run as root (`sudo followit ...`), or grant the capability once.
  Use the actual path to the binary (replace `/path/to/followit` below with
  wherever you installed, extracted or built it): `command -v followit` only
  prints a path when `followit` is already in `PATH`; otherwise specify its
  path directly, or use `./followit` when running from the directory that
  contains it:
  ```bash
  # If followit is already in PATH:
  sudo setcap cap_net_raw+ep "$(command -v followit)"
  # Or point to the binary path explicitly:
  sudo setcap cap_net_raw+ep /path/to/followit
  sudo setcap cap_net_raw+ep ./followit
  ```

  Note that `sudo` resolves a bare command name using the `secure_path`
  configured in `/etc/sudoers` (and `/etc/sudoers.d/`), not your shell's
  `PATH`. If `followit` lives in a directory that is not in `secure_path`
  (for example `~/bin`, `~/go/bin`, a tarball extraction directory, or your
  local build directory), `followit ...` may work directly but
  `sudo followit ...` fails with `command not found`. Either invoke it with an
  absolute path:
  ```bash
  sudo /path/to/followit 8.8.8.8
  # or from the directory containing the binary:
  sudo ./followit 8.8.8.8
  ```
  or create a symlink in a directory that `sudo` trusts (for example
  `/usr/local/bin`; check `sudo grep -E '^[[:space:]]*Defaults.*secure_path' /etc/sudoers /etc/sudoers.d/* 2>/dev/null` or `sudo visudo`):
  ```bash
  sudo ln -s /path/to/followit /usr/local/bin/followit
  sudo followit 8.8.8.8
  ```
- **macOS**: run with `sudo`.
- **Windows 10+**: run from an elevated (Administrator) terminal (Windows 7/8
  are not supported by the Go 1.26+ toolchain).

Without permission the library returns an error wrapping
`followit.ErrPermission` and the CLI prints a readable message with the
`sudo`/`setcap` hint and exits with code `1`.

## CLI usage

Flags must be written **before** targets. Use `--` if a target itself starts
with `-`; a flag placed after a target is reported as a usage error (exit code
`2`) instead of being silently treated as a target.

```bash
# ICMP ping (runs until interrupted by default; -c limits requests)
sudo followit ping www.baidu.com
sudo followit ping -c 4 -i 1s 8.8.8.8
sudo followit ping -c 4 --json 8.8.8.8

# Traceroute (default ICMP; "trace" subcommand optional)
# On a TTY with one target, the full-screen trace TUI opens by default.
sudo followit 8.8.8.8
sudo followit trace --report --show-mpls 8.8.8.8  # report with MPLS labels (default off)
sudo followit trace --report 8.8.8.8     # wait, then print the final grouped report
sudo followit trace example.com 8.8.8.8  # multiple targets use report mode by default
sudo followit trace -p udp 8.8.8.8 8.8.4.4
sudo followit trace -p tcp --port 443 example.com
sudo followit trace -6 2606:4700:4700::1111
sudo followit trace --sequential -m 20 example.com
sudo followit trace --stream www.baidu.com  # print each hop as it completes
sudo followit trace --tui www.baidu.com     # explicit TUI (default on TTY for one target)
sudo followit trace --report --json 8.8.8.8 # schema-1 JSON report (also forces report on TTY)

# Path MTU discovery (UDP/ICMP DF probes; CLI default protocol is UDP)
sudo followit pmtu 8.8.8.8
sudo followit pmtu --per-hop 8.8.8.8      # per-hop PMTU walk from local MTU with retries
sudo followit pmtu --bottleneck 8.8.8.8    # fixed oversized-probe bottleneck scan
sudo followit pmtu --json --output pmtu.json 8.8.8.8
sudo followit pmtu --stream --json 8.8.8.8

# MTR: on a TTY with a single target, the Bubble Tea v2 TUI starts by default
sudo followit mtr 8.8.8.8

# MTR report mode (cycle count defaults to 10 when -c is not given)
sudo followit mtr --report -c 10 8.8.8.8 8.8.4.4

# MTR text stream (one report per cycle; single target; cycles default 0 = continuous)
sudo followit mtr --stream -c 5 8.8.8.8

# Enable reverse DNS (default off; no DNS reverse lookup is made without this)
sudo followit --rdns example.com

# Force TUI (single target, requires TTY), version/help
sudo followit mtr --tui 8.8.8.8
followit version
followit help mtr
```

All output titles use the same convention: `followit <command>  target (ip)  ...`
with lowercase `key: value` fields separated by two spaces, e.g.
`followit trace  target (ip)  protocol: icmp  max-hops: 30  probes: 3`,
`followit mtr  target (ip)  protocol: icmp  cycles: 5`, and
`followit ping  target (ip)  protocol: icmp  payload: 56 bytes`. TUI titles append
`state: running|paused|done`.

### Commands

```text
followit [flags] <target> [target...]        trace (same as "followit trace")
followit ping [flags] <target>               ICMP echo ping
followit trace [flags] <target> [target...]  traceroute text output
followit mtr [flags] <target> [target...]    MTR: TUI on TTY/single target, otherwise report
followit pmtu [flags] <target>               discover path MTU using DF probes
followit version
followit help [command]
```

### JSON output

`--json` selects schema-1 JSON output. Report modes emit one `ExportDocument`
envelope (`schema`, `tool`, `version`, `generated_at`, `mode`, `options`,
`results`); `--stream --json` emits one NDJSON/JSONL event envelope per line with a
monotonically increasing `seq` (trace/MTR/PMTU). `--json` without `--stream`
forces report mode even on a TTY; `--json --tui` is a usage error. JSON errors
still go to stderr: target-level errors appear in the document's `err` fields
with exit code 1, while engine initialization and option/usage errors produce
no stdout and exit 1/2 respectively. Report files written with `--output` use a
temporary file plus atomic rename (preserving existing file permissions and
syncing data before rename); stream files and ping text `--output` are written
incrementally so long-running pings stay bounded in memory.
Empty collections are always emitted as `[]`/`{}`; nullable scalars use JSON
`null`; durations are floating-point milliseconds (`*_ms`). MPLS metadata is
always included in JSON regardless of `--show-mpls`.

### PMTU command

`followit pmtu [flags] <target>` sends DF probes and binary-searches for the
largest payload that reaches the destination, reporting the L3 path MTU
(`MTU = payload + 20/40 IP header + 8 ICMP/UDP header`). The final payload is
confirmed with one extra probe; timeouts are retried and, if still timed out,
mark the result as blackhole-suspected. The CLI protocol
defaults to UDP (library zero value defaults to ICMP); supported protocols are
`udp` and `icmp`. `--per-hop` walks TTLs using the currently known PMTU,
initialized from the local egress interface MTU when it can be determined
(otherwise from the end-to-end path MTU, probing one byte above its payload to
locate a bottleneck). The local MTU is also used as the initial upper bound
for the binary search. Each TTL is probed with the current PMTU; when a hop
reports a smaller MTU (Frag Needed / IPv6 Packet Too Big), the result's path
MTU and payload are updated, the probe size is reduced, and the current TTL is
retried before continuing. Each hop's `MTU` column shows the current path MTU
(L3) at that hop, so the table starts at the local interface MTU and steps
down at bottleneck hops; the bottleneck hop is the one that reported the
smallest lower MTU. The result's top-level `MTU`/`PayloadMTU` remain the
end-to-end verified values: per-hop reports can lower them but never raise
them above the binary-search result. An oversized probe rejected locally (`EMSGSIZE`) falls
back to the known-good path payload. `--bottleneck` is the legacy fixed
oversized-probe scan that locates the bottleneck hop without reducing or
retrying subsequent probes; `--per-hop` and `--bottleneck` are mutually
exclusive. Local `EMSGSIZE`, router Frag Needed / IPv6 Packet Too Big, and
timeout (blackhole suspected) are handled separately; IPv6 PTB values below
1280 are clamped to 1280. DF socket options are best-effort on unsupported platforms.
A discovered MTU exits 0 even when blackhole is suspected; failure to determine
an MTU exits 1; usage errors exit 2. Flags: `-p/--protocol`, `-4/-6`,
`-P/--port` (default 33434), `-w/--timeout` (2s), `--retries` (2, 0–10),
`--min-size` (8), `--max-size` (0 = protocol ceiling), `--per-hop`, `--bottleneck`,
`-f/--first-hop`, `-m/--max-hops`, `--source`, `--rdns`, `--json`, `--output`,
`--stream`.

### Trace and MTR common flags

| Flag | Default | Description |
|---|---|---|
| `-p, --protocol string` | `icmp` | `icmp` \| `udp` \| `tcp` (case-insensitive; unambiguous prefixes like `i`/`u`/`t` accepted) |
| `-4, --ipv4` | off | force IPv4 |
| `-6, --ipv6` | off | force IPv6 (mutually exclusive with `-4`) |
| `-m, --max-hops int` | `30` | maximum TTL / hop limit (1–255) |
| `-f, --first-hop int` | `1` | first TTL |
| `-q, --queries int` | trace `3`, mtr `1` | probes per hop (1–100) |
| `-w, --timeout duration` | trace `3s`, mtr `1s` | per-probe timeout |
| `-P, --port int` | UDP `33434`, TCP `80` | destination port for UDP/TCP (ignored for ICMP) |
| `--parallel int` | `32` | global maximum in-flight probes across all targets |
| `--sequential` | off | disable multi-TTL concurrency (traditional hop-by-hop) |
| `--rdns` | off | enable reverse DNS PTR lookups (default off: zero DNS queries) |
| `--show-mpls` | off | show MPLS label stacks from ICMP extension objects (RFC 4950) in CLI text/TUI output; default off (library results always collect labels) |
| `--source string` | empty | optional local source IP literal; its family must match the target |
| `--payload-size int` | `56` | payload bytes for ICMP/UDP (protocol ceilings: 8–65507 for IPv4/auto; 8–65527 with IPv6-only `-6`; includes 4-byte key + 4-byte per-engine token) |
| `--json` | off | output a schema-1 JSON report (forces report mode; NDJSON/JSONL with `--stream`) |
| `--output string` | stdout | write report/JSON output to `FILE` (`-` means stdout); report files use atomic replace, stream files are written incrementally |
| `-h, --help` | | show help |

`--show-mpls` parses RFC 4884 multi-part ICMP extensions and RFC 4950 MPLS Label
Stack Objects (Class-Num 1, C-Type 1) from ICMP/ICMPv6 Time Exceeded and
Destination Unreachable replies. Both the compliant RFC 4884 length attribute
(32-bit words for ICMPv4, 64-bit words for ICMPv6) and the legacy fixed
128-octet original-datagram layout are accepted; extension version 2 and its
checksum are validated (an all-zero checksum is allowed), while nonzero reserved
bits are ignored for compatibility with non-compliant routers. Each label stack entry
is reported as `[MPLS: Label=<n> TC=<n> S=<0|1> TTL=<n>, ...]`, ordered as
received from the outermost label. Multiple entries in one stack are nested
labels on that probe/responder (each has its own MPLS TTL); they are not
multiple probes — the last entry has `S=1` (bottom of stack), earlier entries
have `S=0`. Trace prints bracketed MPLS lines below the corresponding
hop/probe (`[MPLS: <responder-ip> ...]`), MTR prints the same form below the
affected hop for each responder IP, and the TUI selected-hop details show them
as separate `[MPLS: <responder-ip> ...]` lines below the probes/hosts line.
In both TUIs, `m` toggles MPLS display at runtime (starting from the
`--show-mpls` flag value).

MPLS parsing is always active in the engine: library calls always populate
`Probe.MPLS` / `HopStats.MPLS` when extension data is present, and library
`FormatTrace` / `FormatTraceHop` / `FormatMTRString` render those fields.
`--show-mpls` is a CLI-only display toggle (default off): when omitted, the CLI
passes copies without MPLS metadata to its text/TUI renderers; when set, the
labels are shown. It does not change the library results.

Only `-flag` / `--flag` / `-flag=value` forms are supported for booleans (no
`-flag true`), per Go's standard `flag` package.

Omitting a flag uses its documented default. Explicit invalid values are usage
errors (exit code `2`): negative values, explicit zero for flags whose valid
range starts at 1 (`-f`, `-m`, `-q`, `-w`, `-P`, `--parallel`, `--payload-size`,
`-i`, ping `--max-in-flight`), and out-of-range values (`-m` above `255`, `-P`
above `65535`, `-q` above `100`, `--payload-size` below `8` or above
`65507` (or above `65527` with `-6/--ipv6`), and `-f` greater than `-m`).
The IPv6 65527-byte value is a protocol ceiling before extension headers: IPv6
source fragmentation adds an 8-byte Fragment header (leaving at most 65519
bytes of payload data), path MTU limits can lower the practical maximum
further, and values within the limit can still fail with `EMSGSIZE`.
Ping `-c/--count` and MTR
`-c/--cycles` still accept `0` with their documented continuous/until-interrupted
meanings.

### Trace flags

| Flag | Default | Description |
|---|---|---|
| `--report` | non-TTY or multiple targets | wait for all probes to finish, then print the final grouped trace in target order; explicit flag forces report mode |
| `--stream` | off | print one classic traceroute line per hop in ascending TTL order as each hop finishes (single target only) |
| `--tui` | single target on a TTY | interactive full-screen trace TUI (single target, requires a TTY); explicit flag forces TUI mode |

Trace mode selection: with one target on a TTY and no explicit mode flag,
`trace` opens the TUI. Non-TTY runs, pipes, files, CI and multiple targets use
report output. `--report`, `--stream` and `--tui` are mutually exclusive;
`--stream` rejects multiple targets and `--tui` rejects non-TTY or multiple
targets with exit code `2`.

Streaming output prints the trace header and then one line per hop in ascending
TTL order, with all of that hop's probes on that line using the same formatting
rules as `FormatTrace` (`TTL  host  RTT  RTT ...`, `*` for timeout, `!E` for
error). The header is emitted after target resolution and includes the resolved
target IP (`followit trace  host (ip)  protocol: icmp  max-hops: 30  probes: 3`)
just like `FormatTrace`. A hop line is
printed once that hop's probes finish; higher-TTL hops that complete earlier
are buffered until all lower TTLs have been printed, so TTLs never appear out of
order. If a lower TTL is slow or times out, higher-TTL lines wait for it.
Multi-target traces use report output; `trace --stream` rejects multiple
targets with exit code `2`. Interrupting with `Ctrl+C` stops the stream
gracefully without printing a cancellation error (exit code `0`); any lines
already printed remain on stdout. When `--rdns`/`ResolveRDNS` is enabled on a
stream (`TraceStream`/`TraceStreamReliable` or `trace --stream`), each completed
probe/hop waits for the responder's bounded PTR lookup before its
`EventProbe`/`EventHop` is emitted, so streamed hostnames match the final
result; non-stream `Trace` still fills hostnames asynchronously at the end.
In concurrent mode probe slots are released before this wait, but with
`--sequential --rdns --stream` the wait runs inline before the next TTL probe is
scheduled, so each new responder PTR lookup can delay the next hop by up to the
resolver timeout (2s). Failed lookups wait until the resolver returns or that
timeout expires; the negative result is then cached (30s) so later probes to
the same responder do not wait again.

`trace --tui` is the interactive counterpart (and the default for a single
target on a TTY): it requires one target and a TTY, cannot be combined with
`--report` or `--stream`, and is described below. Its title includes the target
name and resolved IP (`followit trace  target (ip) ...`). The table starts with
the first TTL row and grows as higher TTL probes finish; each `EventProbe` fills its
TTL/query cell as soon as it arrives, so high-TTL probes can appear immediately
without waiting for lower TTLs. Pending cells show `...`, timeouts `*`, and errors `!E`. Once a probe
reaches the destination, rows above the destination TTL are removed so the
table shrinks to the discovered path length. Keys are `↑`/`↓` or `j`/`k` to
select a TTL, `n` to toggle hostname/IP when `--rdns` is enabled, and
`q`/`Ctrl+C` to quit; the table scrolls as a viewport as the selection moves,
and the final TUI view remains on the normal screen after exit. The TUI also
stays open after completion so the selected-hop details and scrollback can be
inspected; press `q` or `Ctrl+C` to exit.

### MTR flags

| Flag | Default | Description |
|---|---|---|
| `-c, --cycles int` | TUI/stream `0` (continuous); report `10` when not set | number of cycles |
| `-i, --interval duration` | `1s` | wait between cycles, measured from the end of a cycle |
| `--rediscovery-threshold int` | `3` | consecutive completed cycles with no destination response before a full-range path rediscovery scan (range 1–100) |
| `--report` | off | print the final MTR table after the configured cycles |
| `--stream` | off | print one report per cycle (single target only) |
| `--tui` | TTY auto | force the interactive TUI (single target, requires a TTY) |

Mode selection: a single target on a TTY without `--report`/`--stream` opens
the TUI; `--json` (without `--stream`) or `--output` forces report mode and
`--json --tui`/`--output --tui` are usage errors; `--report` prints a final
table (default 10 cycles unless `-c` is given); `--stream` prints each
completed cycle; multiple targets always use report mode; `--tui` and `--stream`
reject multiple targets with exit code `2`. Non-TTY single-target `mtr` without
flags also uses report mode with 10 cycles.

### Ping flags

| Flag | Default | Description |
|---|---|---|
| `-c, --count int` | `0` (until interrupted) | number of ICMP Echo requests; `0` runs until `SIGINT`/`SIGTERM` |
| `-i, --interval duration` | `1s` | wait between request sends (minimum `1ms`) |
| `--max-in-flight int` | `32` | maximum concurrent ICMP Echo probes (minimum `1`) |
| `--yes` | off | skip the high-rate/backpressure confirmation prompt (required in non-interactive runs) |
| `-w, --timeout duration` | `3s` | per-reply timeout |
| `-4, --ipv4` | off | force IPv4 |
| `-6, --ipv6` | off | force IPv6 (mutually exclusive with `-4`) |
| `--source string` | empty | optional local source IP literal; its family must match the target |
| `--payload-size int` | `56` | ICMP Echo data bytes (protocol ceilings: 8–65507 for IPv4/auto; 8–65527 with IPv6-only `-6`; includes 4-byte key + 4-byte per-engine token) |
| `--sequential` | off | wait for each probe's reply or timeout before waiting the interval and sending the next request |
| `--json` | off | output one final schema-1 JSON summary instead of text |
| `--output string` | stdout | write report/JSON output to `FILE` (`-` means stdout) |
| `-h, --help` | | show help |

`followit ping` accepts one target and only the flags in the table above;
trace/MTR flags such as `-p`, `-m`, `-f`, `-q`, `-P`, `--parallel`, and
`--rdns` are not valid for ping, and `ping --stream` is a usage error. JSON
output is emitted once at the end as `PingResultDTO`; per-reply JSON and ping
NDJSON/JSONL are not provided. By default it sends ICMP/ICMPv6 Echo requests
on the configured interval without waiting for the previous timeout before
scheduling the next request. At most `--max-in-flight` probes (default `32`)
are in flight at once; when every slot is busy, a due send waits for a
completion before proceeding (backpressure) instead of launching unbounded
probes or dropping requests. `-i/--interval` accepts values down to `1ms`;
smaller positive values fail with a usage error. With `--sequential`, at most
one probe is in flight: the next request is sent after the current reply or
timeout completes and the `-i` interval elapses. Each reply or timeout is
printed as it completes, followed by a summary with transmitted/received
counts, loss percentage, and RTT min/avg/max. On Linux, macOS and Windows,
reply lines also include the received packet TTL / IPv6 Hop Limit
(`ttl=<n>`); platforms without reply TTL support omit the field. TTL capture
is best-effort: if the OS or sandbox rejects the TTL/Hop Limit socket option
or control-message read, raw sockets still open and work with TTL `0` (the
`ttl=` field is omitted). Like standard ping, it exits with code `1` when no
reply was received; interruption (`Ctrl+C`) prints the summary so far.

High-rate ping settings require confirmation before any probe is sent:
an interval below `10ms`, or (outside `--sequential`) an interval below
`100ms` whose `timeout/interval` ratio exceeds `--max-in-flight`. A
single-probe run (`-c 1`) is exempt regardless of the other settings;
multi-probe runs keep the rate checks (for example `-c 100 -i 1ms` still
prompts). Lowering `--max-in-flight` alone does not trigger confirmation for
widely spaced sends (for example the defaults with `--max-in-flight 1` only
pace sends via backpressure). On a TTY (stdin and stdout), `followit ping`
prints a warning and asks `Continue? [y/N]`; answering no exits with code `1`
without probing. In non-interactive runs the same settings are a usage error
(exit code `2`) unless `--yes` is passed; `--yes` confirms the parameters
without prompting. Normal-rate settings never prompt.

### Exit codes

- `0`: no engine-level or target-level error; for `ping`, at least one echo
  reply was received.
- `1`: engine initialization error (for example permission denied), any
  target-level error, `ping` received no replies, or the ping confirmation
  prompt was declined.
- `2`: usage/argument error (including flags after targets, `-4` with `-6`,
  invalid protocol, missing target, interval below `1ms`, or high-rate ping
  settings without `--yes` in a non-interactive run).

`SIGINT`/`SIGTERM` cancel the context. Partial trace/MTR results are printed
where available, `ping` prints its summary so far, and the TUI restores the
terminal (alternate screen, cursor, raw mode). The TUI also handles
`Ctrl+C`/`q` itself. After leaving the alternate screen, it reprints the final
TUI view (the last `viewString`, including its title, table/status and footer)
to the normal screen so the final result stays in terminal scrollback.

### TUI keys

| Key | Action |
|---|---|
| `q`, `Ctrl+C` | quit and restore terminal |
| `p`, space | pause/resume sampling. Pausing stops new cycles from starting (an in-flight cycle may finish); resuming continues accumulating the same statistics |
| `r` | reset statistics and restart from cycle 1 (also clears the discovered path cap and rediscovery miss counter; longer routes are normally rediscovered automatically after the configured number of consecutive misses; if paused, remains paused until resumed) |
| `n` | toggle hostname/IP display when `--rdns` is enabled; without rDNS only IPs are shown |
| `m` | toggle MPLS label display in the selected-hop detail; initial state follows `--show-mpls` |
| `↑`/`↓`, `j`/`k` | select a hop row; the selected TTL's full responder list is shown below the table |

The Host column shows one primary responder per hop. When a hop has multiple
responders (for example due to ECMP), it is displayed as `primary +N` where `N`
is the number of additional responders; the selected hop's complete responder
list appears below the table, wrapped to the terminal width. On narrow
terminals the Host column shrinks so the statistics columns remain visible.
`--report` and `--stream` text tables keep the comma-separated host format.

When the hop table is taller than the terminal, the table becomes a viewport:
the title, footer, header and selected-hop detail remain fixed, and the visible
TTL rows scroll with the selected row so its `>` marker stays on screen as you
move through hops.

`trace --tui` uses the same navigation keys (`↑`/`↓`/`j`/`k`, `n`, `m`,
`q`/`Ctrl+C`) over TTL rows; `m` toggles MPLS label display in the selected-hop
detail (starting from `--show-mpls`). It has no pause/reset controls because a
trace is one-shot. Pending probes show `...`, timeouts `*`, errors `!E`, and rows appear
as TTLs are discovered and are removed above the destination; selected-hop
probe details appear below the table and the viewport follows the selected hop
so taller outputs can be scrolled with `↑`/`↓`/`j`/`k`. It stays open after
completion until `q`/`Ctrl+C` is pressed, then reprints the final view on the
normal screen.

The TUI supports one target at a time and only consumes the public root-package
API (`MTRMonitor`, `MTRReport`, `TraceStreamReliable`).

## Library usage

The root package `github.com/wukgdu/followit` is the public API. Internal
implementation lives under `internal/`.

### Traceroute

```go
results, err := followit.Trace(ctx, []string{"8.8.8.8", "example.com"}, followit.Options{
    Protocol:  followit.ProtocolICMP, // default
    IPVersion: followit.IPAny,        // prefers IPv4 when both exist
    MaxHops:   30,
    Queries:   3,
    Timeout:   3 * time.Second,
    Parallel:  32,
    // ResolveRDNS defaults to false (no reverse DNS queries).
    // Probe.MPLS / HopStats.MPLS carry MPLS labels automatically when present.
})
```

`Trace` probes all targets concurrently through one shared engine and returns
results in input order. A failed target is reported in `TraceResult.Err`
without canceling other targets; the top-level error is reserved for option
validation or engine initialization (for example `ErrPermission`). Zero-valued
`Options`/`MTROptions` fields select defaults; negative or out-of-range fields
return an error wrapping `ErrInvalidArg`.

`TraceStream` and `TraceStreamReliable` emit the same event types
(`EventTargetResolved`, `EventProbe`, `EventHop`, `EventTargetDone`,
`EventDone`) and close the channel after `EventDone`. `EventTargetResolved`
carries `Target` and the resolved `Addr` and is emitted before that target's
probes (it is omitted when target resolution fails); `EventProbe.Query` is the
zero-based query index within `EventProbe.TTL`; `EventHop` carries the
completed probes in query order. While `ctx` is active both deliver critical
events (`EventTargetResolved`, `EventTargetDone`, `EventDone`), so consumers
should drain the channel until it closes on normal runs. If `ctx` is canceled
and the consumer stops draining, blocked sends are abandoned so the channel
still closes and raw sockets are released. They differ in how progress events
(`EventProbe`, `EventHop`) are sent:

| | `TraceStream` | `TraceStreamReliable` |
|---|---|---|
| Progress delivery | non-blocking; events may be dropped if the channel buffer is full | blocking until consumed or `ctx` canceled; every `EventProbe` and `EventHop` is delivered on normal runs |
| Backpressure | none; a slow consumer loses progress events | a slow consumer blocks progress sends until it reads or cancels |
| Typical use | best-effort progress UI | output that must not miss a hop/probe (used by `trace --stream`) |

`trace --stream` uses `TraceStreamReliable`, buffers `EventHop` events to print
hops in ascending TTL order, and formats each hop with `FormatTraceHop`. A
complete runnable example is in `examples/stream/main.go`:

```go
ch, err := followit.TraceStreamReliable(ctx, []string{"8.8.8.8"}, followit.Options{})
if err != nil {
    return err
}
for ev := range ch {
    switch ev.Type {
    case followit.EventHop:
        if ev.Hop != nil {
            followit.FormatTraceHop(os.Stdout, *ev.Hop)
        }
    case followit.EventTargetDone:
        if ev.Err != nil {
            fmt.Fprintln(os.Stderr, ev.Err)
        }
    }
}
```

### Ping

```go
res, err := followit.Ping(ctx, "8.8.8.8", followit.PingOptions{
    Count:       4,                // 0 = run until ctx is canceled
    Interval:    time.Second,      // default 1s; minimum 1ms
    Timeout:     3 * time.Second,
    MaxInFlight: 32,               // optional; default 32, minimum 1 when set
    OnReply: func(reply followit.PingReply) {
        if reply.Status == followit.StatusDestination {
            fmt.Println(reply.Seq, reply.Addr, reply.RTT)
        }
    },
})
```

`Ping` sends ICMP/ICMPv6 Echo requests and returns cumulative `PingResult`
statistics (`Sent`, `Received`, `LossPct`, `Min`, `Avg`, `Max`). `Interval`
must be at least `1ms`; `MaxInFlight` defaults to `32` and caps concurrent
probes, waiting for a slot when the cap is reached instead of dropping
requests. Optional `OnResolved` is called once after target resolution and
`OnReply` is called once per probe (reply or timeout). `PingReply.TTL` carries
the received packet TTL / IPv6 Hop Limit on Linux, macOS and Windows and is
`0` when unavailable. With
`Count == 0` it runs until `ctx` is canceled; initialization and option errors
are returned directly, while target resolution/family errors are reported in
`PingResult.Err`. The high-rate warning and `--yes` confirmation behavior lives
in the CLI; the library always enforces the interval minimum and in-flight
cap. A complete runnable example is in `examples/ping/main.go`.

### MTR

```go
reports, err := followit.MTR(ctx, []string{"8.8.8.8"}, followit.MTROptions{
    Cycles:               10,
    Interval:             time.Second,
    RediscoveryThreshold: 3, // optional; default 3, consecutive missed cycles
    Options:              followit.Options{Protocol: followit.ProtocolICMP},
})

ch, err := followit.MTRStream(ctx, "8.8.8.8", followit.MTROptions{
    Interval: time.Second, // Cycles 0 = until ctx is canceled
})
for snap := range ch {
    if snap.Report != nil {
        followit.FormatMTR(os.Stdout, snap.Report)
    }
    if snap.Done {
        // final snapshot; snap.Err is ctx.Err() on cancellation or a fatal
        // receiver read failure
    }
}
```

`MTR` returns reports in target order. `MTRStream` supports a single target,
emits one deep-copied snapshot per completed cycle, then a final
`Done: true` snapshot and closes the channel. Snapshot reporting respects
cancellation, and `MTRReport.Err` / the final snapshot's `Err` equal
`ctx.Err()` on cancellation. Transient raw receiver read errors are retried
briefly; a fatal or persistent receiver read failure aborts the session with
`ErrReadFailed` in the report/snapshot. Active and future probes on that address
family fail with the same sentinel instead of silently timing out; `Trace`
surfaces it in `TraceResult.Err` (and stream `EventTargetDone.Err`), and `Ping`
stops scheduling new probes when it observes the fatal error and returns it in
`PingResult.Err`. Each API also preserves the per-probe/per-reply error detail.
The first cycle schedules the full
`FirstHop..MaxHops` range so the whole path is discovered immediately; once a
probe reports the destination, pending or in-flight probes at higher TTLs are
skipped/canceled within the same cycle (like `Trace`'s reached-TTL cutoff),
while remaining queries at or below that TTL finish. Later cycles probe only up
to the discovered destination TTL, keeping `Sent` equal across hops and
reducing bursts that could trigger router ICMP rate limiting.

Path changes are handled automatically in both directions. A shorter path is
picked up immediately when a lower TTL reports the destination. If
`RediscoveryThreshold` consecutive completed cycles (default `3`, configurable
with `MTROptions.RediscoveryThreshold` or `mtr --rediscovery-threshold`) get no
destination response at all from the currently discovered destination TTL (for
example the route grew and the old destination TTL is now an intermediate hop
or times out), the next cycle temporarily probes the full `FirstHop..MaxHops`
range to rediscover the destination; that discovery scan is not counted as a
normal cycle or added to statistics. When that scan starts,
`MTRStream`/`MTRMonitor` emit a transient status snapshot with
`MTRSnapshot.Rediscovering=true` (and `Report == nil`), not counted as a cycle;
`mtr --stream` prints `Rediscovering path after destination loss...` and the MTR
TUI shows the same status while retaining the last report. If the destination
is confirmed at a higher TTL, accumulated statistics are reset automatically
(cycles restart at 1) before normal capped sampling resumes, preserving equal
`Sent` across the new path. If the same or a lower TTL is confirmed, existing
statistics are kept. The miss counter resets after any destination response,
after a rediscovery scan, and on reset, so sustained destination silence performs
at most one full-range scan per threshold cycles instead of every other cycle.
Manual reset (`r` in the TUI or `MTRMonitor.Reset`) still clears statistics and
path state immediately. Setting the threshold to `1` restores the old behavior
of scanning after every missed cycle.

`NewMTRMonitor` / `*MTRMonitor` provide the controllable session used by the
TUI (`Snapshots`, `Pause`, `Resume`, `Reset`, `Close`) through the public API.

### Formatting

`FormatTrace(w, result)`, `FormatTraceHop(w, hop)`, `FormatMTR(w, report)` and
`FormatMTRString(report)` render classic traceroute text and the MTR table
columns `TTL | Host | Loss% | Snt | Last | Avg | Best | Wrst | StDev`. Trace
timeouts appear as `*`, probe errors as `!E`; `FormatTraceHop` renders one hop
line and is used by `trace --stream`. MTR hosts show hostname when reverse DNS
succeeded, otherwise IP, and multiple responders are comma separated.

## How reply matching works

Each `Trace`/`MTR` call creates one engine with one shared raw ICMP socket per
address family. Every probe gets an in-flight-unique identifier and results
are matched through protocol-specific indexes rather than linear scans:

- **ICMP**: random 16-bit engine Echo ID and a random 4-byte per-engine
  payload token; monotonic 32-bit probe key starting at a random per-engine
  value with `seq = uint16(key)` unique among in-flight probes; payload begins
  with the 4-byte key and the 4-byte token. Echo Replies must come from the target and carry matching
  ID/seq/key/token; Time Exceeded/Unreachable messages match the quoted
  `(ID, seq, target IP)`.
- **UDP**: an engine-wide destination port allocator; each probe binds an
  OS-assigned local source port and the connected UDP socket stays open while
  the probe is pending so the kernel cannot reuse that port during the wait.
  Before sending, the pending probe is indexed by
  `(quoted src port, quoted dst port, quoted dst IP)`; only errors quoting this
  probe's exact tuple match it, even when other engines/processes use the same
  destination port and target. Port Unreachable is only treated as arrival
  when the responder is the target. Released destination ports are quarantined
  before reuse.
- **TCP**: each probe binds its socket to the source IP (or wildcard) with
  port 0, reads the OS-assigned local source port via `getsockname`, registers
  the pending probe under the `(quoted src port, dst port, target IP)` tuple,
  and only then begins `connect`. Source ports therefore come from the same
  kernel ephemeral allocator as normal outbound sockets instead of a fixed
  40000–60000 pool. On Unix/macOS this happens inside `net.Dialer.Control`
  before Go's non-blocking connect/poll; on Windows a manually created
  overlapped winsock socket binds port 0 and uses overlapped `ConnectEx` (Go's
  ConnectEx path rebinds sockets already bound in `Control`). Cancellation
  calls `CancelIoEx` and waits for the connect operation to finish before the
  owning goroutine closes the socket, instead of calling `closesocket` from
  another goroutine during a blocking connect. TCP send timestamps are
  recorded at the latest available point (Windows immediately before
  `ConnectEx`, Unix at the end of `Dialer.Control`), while ICMP/UDP mark
  immediately before `WriteTo`/`Write`.
  Retryable bind failures (`EADDRINUSE`, Windows `WSAEACCES` from
  excluded/reserved ranges) or an engine port/tuple collision
  (`ErrTCPPortInUse`) open a fresh socket for the next attempt (up to 32
  attempts). Connect success or RST means destination; other connect errors
  keep the pending entry alive so the shared ICMP receiver can deliver Time
  Exceeded/Unreachable. Released source ports are quarantined per engine
  before reuse.

- **UDP/TCP/ICMP error matching**: as described above, UDP and TCP match the
  quoted 5-tuple (with kernel-assigned source ports), while ICMP error matching
  can only use the quoted 16-bit Echo ID and 16-bit sequence number from the
  first 8 transport bytes (the 32-bit payload key/token is not quoted by ICMP
  errors). An off-path attacker who guesses the random 16-bit ID and the
  sequential sequence number can inject a false hop error, as with classic
  traceroute; this matching is not an authentication boundary.

Quoted packet parsing handles IPv4 variable IHL and IPv6 base headers with
Hop-by-Hop, Routing, Fragment (first fragment), AH and Destination Options
extension headers. Malformed/truncated packets are ignored and fuzzed.

## Privacy

- Core packages and CLI import no HTTP client, make no third-party API calls,
  have no telemetry, no update checks and no configuration files.
- No system network commands are executed.
- Reverse DNS is off by default: with `ResolveRDNS`/`--rdns` off, no PTR query
  is issued. When enabled, lookups use only the system resolver for responder
  IPs, run asynchronously off the probe path, are bounded by a short timeout,
  and use an in-process cache with singleflight de-duplication.

## Limitations and notes

- **Raw socket privileges**: no unprivileged ICMP (`udp4`/`udp6`) or Linux
  `IP_RECVERR` backend in v1.
- **Trace scheduling footprint**: concurrent trace pre-schedules up to
  `(MaxHops - FirstHop + 1) × Queries` goroutines per target (`Queries` is
  capped at 100); many targets multiply this count, although actual in-flight
  probes remain limited by `--parallel`.
- **Concurrent probing vs ICMP rate limiting**: concurrent multi-TTL probes
  can trigger router ICMP rate limiting, which shows up as timeouts on far
  hops. Use `--sequential` or lower `--parallel` to mitigate. MTR intermediate
  hop loss can also be caused by router ICMP rate limiting; followit does not
  draw conclusions from it.
- **ICMP Echo Reply source matching**: Echo Replies are accepted only when the
  responder address exactly matches the resolved target address (`peer.Equal`
  against the target IP). A multi-homed target that replies from a different
  interface address may therefore appear as a timeout.
- **TCP is best-effort**: it relies on the host kernel's `connect` behavior,
  cannot bypass local firewalls, and filtered ports simply wait for the probe
  timeout. Windows TCP behavior remains experimental, including the overlapped
  `ConnectEx`/`CancelIoEx` path and its real-hardware verification beyond the
  CI loopback suite.
- **Multiple concurrent engines/processes**: each `Trace`/`MTR` call owns an
  independent engine, UDP port allocator and raw ICMP receiver; there is no
  cross-process shared port pool or coordinator. Concurrent calls in one
  process and multiple followit processes are supported and disambiguated by
  random ICMP IDs/keys, bound UDP source ports in the matching tuple, and TCP
  sockets bound through kernel ephemeral-port allocation (`port 0` +
  `getsockname`) with retries on bind failures or per-engine port quarantine
  collisions (Windows `WSAEADDRINUSE`/`WSAEACCES` and Linux/macOS
  `EADDRINUSE` are retried with a fresh socket). Limits remain: TCP source
  ports share the OS ephemeral range with other applications, so bind
  collisions/retries or ephemeral exhaustion can still happen under extreme
  local load; 32 consecutive retries fail the probe; recently released TCP
  ports are quarantined per engine and can cause extra retry attempts if the
  kernel immediately reassigns them; UDP holds a local ephemeral source port
  for each active probe; per-engine quarantine can exhaust the UDP destination
  range under extreme concurrency/long timeouts; and the 16-bit randomized
  ICMP Echo ID has a small theoretical collision probability across very many
  simultaneous processes, further guarded by the per-engine random 32-bit
  payload token and key/seq validation.
- **NAT/middlebox rewriting of quoted ICMP error payloads**: UDP probes match
  replies by the quoted `(source port, destination port, target IP)` tuple.
  This assumes NAT/connection-tracking devices translate the embedded original
  IP/UDP header of ICMP errors consistently with RFC 5508-like behavior (and
  that destination ports are not remapped) before the error reaches the raw
  ICMP socket. Common Linux conntrack, home routers and cloud NATs do this. An
  unusual NAT/load balancer that rewrites only the outer ICMP destination or
  leaves the quoted UDP source port translated can cause real Time Exceeded or
  Port Unreachable messages to miss the tuple and be ignored (fail-closed):
  affected hops/timeouts increase, but the packet is not matched to the wrong
  probe. TCP matching for intermediate-hop Time Exceeded has the same
  dependency on quoted TCP source ports; TCP destination detection by connect
  success/RST does not. When troubleshooting behind such middleboxes, compare
  with ICMP mode / a direct path and be cautious about attributing extra
  timeouts or loss to the remote path.
- **Platform support matrix** (Windows support targets Windows 10 or later;
  Windows 7/8 are not supported by the required Go toolchain):

  | | Linux | macOS | Windows |
  |---|---|---|---|
  | Library + CLI build | ✅ | ✅ | ✅ |
  | Unit tests | ✅ (CI) | ✅ (CI) | ✅ pure-logic tests (CI) |
  | Real probing | ✅ full, tested incl. 2-hop netns; external full-path test is opt-in (skipped on GitHub-hosted runners: inbound ICMP blocked) | ✅ loopback integration passes in CI (needs sudo); full-path/netns probing not run in CI | ⚠️ experimental: CI loopback ICMP/TCP; external full-path test is opt-in (skipped on GitHub-hosted runners: inbound ICMP blocked); UDP loopback skip remains |
  | TUI | ✅ | ✅ expected | ✅ builds; behavior best-effort |

- IPv6 quoted packets that are non-first fragments cannot expose transport
  headers and are ignored.
- Not in v1: ASN/GeoIP/WHOIS enrichment, non-MPLS ICMP extension objects,
  CSV/HTML/SVG export, multi-target TUI, active Paris-style ECMP probing,
  daemon/config files, MCP server, Web UI, auto-update, remote probe networks.

## Development

```bash
go test ./...                 # unit tests, no privileges required
go test -race ./...
go vet ./...
make cover                    # coverage summary
go test -fuzz=FuzzExtractQuoted ./internal/engine -fuzztime=10s
make test-integration         # Linux loopback + 2-hop netns tests (unshare -rn or root)
make release                  # cross-build release archives + checksums into dist/
./scripts/release.sh v0.6.0   # or pass an explicit version
make goreleaser               # run GoReleaser (release --clean) using .goreleaser.yml
```

`scripts/release.sh` builds statically linked `linux/darwin/windows` binaries for
`amd64`/`arm64` (`windows/amd64` only for Windows), injects the version into
`followit.Version`, packages each target with `LICENSE`, `README.md`,
`README.zh-CN.md`, `CHANGELOG.md` and `NOTICE`, and writes
`dist/checksums.txt` with SHA-256 checksums. It runs locally without GoReleaser
and writes the same artifact layout as `.goreleaser.yml` to the git-ignored
`dist/` directory (archives are rebuilt locally, so archive bytes/timestamps
are not necessarily bit-identical to a GoReleaser run).

#### GoReleaser

`.goreleaser.yml` is configured for pure-Go (`CGO_ENABLED=0`) cross-builds:
`linux`/`darwin` `amd64` + `arm64` and `windows/amd64`, with version injection
into `followit.Version`, `.tar.gz` archives (`.zip` for Windows) and
`checksums.txt`. GoReleaser writes its build output to `dist/` (also
git-ignored).

```bash
# Local snapshot build without publishing (works with a dirty work tree):
make goreleaser GORELEASER_FLAGS="--snapshot"

# Full local release from a clean tagged checkout; requires GITHUB_TOKEN in the
# environment for publishing the GitHub release:
git tag -a v0.6.0 -m "followit v0.6.0"
make goreleaser
```

CI runs on pushes to `main` and pull requests. Pushing a version tag (`v*`)
triggers a separate Release workflow (`.github/workflows/release.yml`) that only
runs the release job and does not re-run the test suite. The release workflow
does not independently check CI status, so push `main`, wait for CI to pass,
and then push the version tag:

```bash
git push origin main
# wait for the CI workflow to succeed for this commit
git tag -a v0.6.0 -m "followit v0.6.0"
git push origin v0.6.0
```

The release job runs GoReleaser v2 with `release --clean` on `ubuntu-latest`,
uses the Go version from `go.mod`, fetches full git history for changelog/tag
metadata, has `contents: write` permission, and publishes the GitHub release
with the configured archives and `checksums.txt` using the built-in
`GITHUB_TOKEN`. Before GoReleaser runs, the job executes
`scripts/release-notes.sh "$GITHUB_REF_NAME" "$RUNNER_TEMP/followit-release-notes.md"`
to extract the matching version section from `CHANGELOG.md` (for example
`## [0.6.0]`) and passes it via `--release-notes`, so the GitHub Release body
contains the curated changelog section instead of GoReleaser's default
commit-based changelog; a missing or empty section fails the release job.

`make goreleaser` runs `goreleaser release --clean` and appends
`GORELEASER_FLAGS` when provided. It requires GoReleaser to be installed
(`GORELEASER=/path/to/goreleaser` can override the binary). Set `GITHUB_TOKEN`
when `--skip=publish` is not used; GoReleaser refuses a non-clean git state for
a real release, so commit changes and create/push the version tag first. The
manual `make release` path remains available when GoReleaser is not installed
or a local `dist/` bundle is preferred. For a local GoReleaser release with
the curated changelog body, extract the notes first and pass the flag:

```bash
./scripts/release-notes.sh v0.6.0 /tmp/followit-release-notes.md
make goreleaser GORELEASER_FLAGS="--release-notes=/tmp/followit-release-notes.md"
```

`make test-integration` runs `scripts/integration.sh`, which re-executes in
`unshare -rn` when available (or uses root), runs loopback tests, then builds a
client → router → target 2-hop veth topology with child network namespaces. It
disables `icmp_ratelimit`/`icmp_ratemask` in the experiment namespaces to avoid
rate-limit artifacts, and exercises ICMP/UDP/TCP over IPv4 and IPv6, including
20 repeated concurrent TCP traces to guard against lost first hops and MTR
`Sent` equality checks. If neither `unshare -rn` nor root is available, the
script/tests skip with a clear message.

`TestLinuxIntegrationRemotePath` (`integration_remote_linux_test.go`) reuses
the shared full-path checks in `integration_remote_test.go`: multi-hop Trace
and two-cycle MTR for ICMP/UDP/TCP, requiring an intermediate responder and
the destination. The workflow sets `FOLLOWIT_LINUX_REMOTE_TARGET=8.8.8.8`, but
the test skips on GitHub-hosted runners because they run on Azure VMs that
block inbound ICMP, so external Trace/MTR cannot receive ICMP replies or
errors ([GitHub-hosted runners documentation](https://docs.github.com/en/actions/concepts/runners/github-hosted-runners)).
Run it on a self-hosted runner or local network with root/raw-socket
privileges; it skips unless `FOLLOWIT_LINUX_REMOTE_TARGET` is set:

```bash
sudo env "PATH=$PATH" FOLLOWIT_LINUX_REMOTE_TARGET=8.8.8.8 \
  go test -tags integration -v -count=1 -timeout 300s \
  -run '^TestLinuxIntegrationRemotePath$' .
```

The macOS job also runs the real-socket loopback integration tests (ICMP/UDP/TCP
Trace, MTR, MTRStream and concurrent same-target traces) with `sudo`:

```bash
sudo env "PATH=$PATH" go test -tags integration -v -count=1 -timeout 180s \
  -run '^TestIntegration(Loopback|ConcurrentTraces)' .
```

Raw sockets on macOS require root; these loopback tests pass on the macOS CI
runner. If a local runner lacks privileges or support, the tests skip with the
OS error instead of falsely passing.

Windows real-socket integration tests live in
`integration_windows_test.go` behind `//go:build integration && windows`.
The `windows` job in `.github/workflows/ci.yml` runs them on `windows-latest`
on pushes/PRs and on manual `workflow_dispatch`:

```text
Actions -> CI -> Run workflow
```

It runs two steps under `-tags integration`:

1. **Loopback**: IPv4 loopback ICMP/UDP/TCP Trace (concurrent + sequential),
   MTR, optional IPv6 loopback, and two concurrent same-target traces. On a
   non-elevated Windows runner or an environment without raw-socket support the
   tests call `t.Skip` with the OS error; a real probing defect still fails the
   job. On `windows-latest`, ICMP and TCP loopback pass; UDP loopback probes are
   sent but the locally generated ICMP Port Unreachable is not delivered to the
   raw ICMP socket, so those subtests skip with an explicit message.
2. **Full path (opt-in)**: `TestWindowsIntegrationRemotePath` runs multi-hop
   Trace and two-cycle MTR for ICMP, UDP and TCP against an external IP literal
   supplied by `FOLLOWIT_WINDOWS_REMOTE_TARGET` (the workflow sets `8.8.8.8`).
   It checks that at least one intermediate responder and the destination are
   observed, but automatically skips on GitHub-hosted runners because inbound
   ICMP is blocked on Azure-hosted VMs ([docs](https://docs.github.com/en/actions/concepts/runners/github-hosted-runners)).
   Run it locally or on a self-hosted runner with that environment variable set
   (it skips when unset). To reproduce:

```powershell
go test -tags integration -v -count=1 -timeout 180s -run '^TestWindowsIntegration(Loopback|PingTTL|IPv6Loopback|ConcurrentSameTarget)$' .
$env:FOLLOWIT_WINDOWS_REMOTE_TARGET = "8.8.8.8"
go test -tags integration -v -count=1 -timeout 300s -run '^TestWindowsIntegrationRemotePath$' .
```

CI uses the Go version from `go.mod` (`go-version-file`) across Linux (vet,
race, coverage, build), macOS (vet, race, loopback integration with sudo,
build), Windows (test, build, real-socket loopback integration), a
cross-compilation job, and a Linux integration job (loopback + 2-hop netns).
The external full-path steps on Linux and Windows are present but auto-skip on
GitHub-hosted runners because inbound ICMP is blocked.

## License and acknowledgements

MIT — see [LICENSE](LICENSE) and [NOTICE](NOTICE). This is a clean-room
implementation; its design was informed by ideas and lessons from
`hervehildenbrand/gtrace` and `ttlbb/gotrace`, but no source code, comments,
strings or file structures were copied from them.
