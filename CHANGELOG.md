# Changelog

All notable changes to followit are documented in this file. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/) and this
project adheres to [Semantic Versioning](https://semver.org/).

## [0.6.1] - 2026-12-28

### Fixed

- Atomic output files preserve existing permissions (new files use 0644),
  fsync temp data before rename, and best-effort fsync the parent directory;
  ping text `--output` now streams incrementally instead of buffering all
  replies in memory, so `-c 0` pings stay bounded.
- Narrow-terminal TUI rendering now keeps the table header visible instead of
  dropping the table when detail/status lines fill the height, retains the
  header when only one table line fits, and measures/truncates/wraps using
  terminal display width (wide CJK/emoji and combining runes) instead of rune
  count.
- MTR TUI now continues consuming snapshots after a nil snapshot instead of
  stalling its update loop.
- `--` now terminates flags anywhere in the positional target list, so
  `followit trace a -- -b` treats `-b` as a target instead of reporting a
  misleading `"--" after targets` error.
- Unknown root subcommands (for example `followit pmtuu 8.8.8.8`) are now
  rejected as usage errors instead of being silently treated as trace
  targets; implicit traceroute still accepts flags, IP literals, hostnames
  containing `.`/`:`, and `localhost`.
- JSON stream/report schema consistency: trace `probe` events always include
  `query` (including 0) while other events omit it, MTR stream events omit
  `err` when nil like trace/PMTU, PMTU options always include `bottleneck`
  (`true`/`false`), and ping options retain `source`.
- PMTU binary search now confirms the final known-good payload with an extra
  probe; a timeout during confirmation retries and marks the result
  blackhole-suspected instead of relying on an unchecked value.
- The per-hop PMTU walk no longer raises the end-to-end verified result MTU
  above the binary-search value when a hop reports an intermediate MTU; the
  verified result can only be lowered, while each hop still records its
  current path MTU for display.
- Trace JSON `probe.ttl` now carries the received IP TTL / IPv6 Hop Limit
  from the probe result instead of always reporting 0; public `Probe` gained
  a `TTL` field.
- Ctrl+C (`context.Canceled`) and `context.DeadlineExceeded` are treated as
  normal termination consistently in trace/MTR report and JSON modes (no
  error stderr, exit status 0), matching stream and ping behavior.
- `pmtu --retries 0` is no longer silently rewritten to 2 in the library;
  `PMTUOptions.RetriesSet` allows explicit zero retries while preserving the
  zero-value default of 2, and the CLI always sets it.

### Changed

- `pmtu --per-hop` now walks TTLs using the currently known PMTU, initialized
  from the local egress interface MTU when available (also used as the initial
  upper bound for the binary search; otherwise the end-to-end path MTU is
  used). When a hop reports a smaller MTU (Frag Needed / IPv6 Packet Too Big),
  the result's path MTU/payload and the probe size are reduced and the current
  TTL is retried before continuing; each hop records the current path MTU, so
  the table shows the step down from the local interface MTU. It falls back to
  the known-good path payload when a probe is rejected locally, and stops at
  the destination instead of repeating a fixed oversized probe through all
  remaining TTLs. The previous fixed oversized-probe behavior is available as
  `pmtu --bottleneck`; `--per-hop` and `--bottleneck` are mutually exclusive.

## [0.6.0] - 2026-12-22

### Added

- Schema-1 JSON export for trace, MTR, ping, and PMTU:
  `WriteTraceJSON`, `WriteMTRJSON`, `WritePingJSON`, `WritePMTUJSON`, and the
  stateful `NDJSONEncoder` for trace/MTR/PMTU stream events (NDJSON/JSONL); CLI `--json`
  and `--output FILE` support (atomic report files, incremental stream files).
  JSON always exports MPLS metadata regardless of `--show-mpls`, uses stable
  empty collections (`[]`/`{}`), typed nullable fields, and deterministic
  ordering; `--json` forces report mode unless `--stream` is set, while
  `--json --tui` and ping `--stream` are usage errors.
- `followit pmtu` with public `PMTU`, `PMTUStream`, `PMTUOptions`,
  `PMTUResult`, and `PMTUHop` APIs: DF-based binary search for path MTU over
  UDP or ICMP, optional `--per-hop` bottleneck location, local
  `EMSGSIZE` handling, IPv6 Packet Too Big parsing and minimum-MTU clamping,
  blackhole-suspected reporting, `--json`/`--output`/`--stream`, and
  trace-style text output. Engine/probe additions include
  `Notification.NextHopMTU`, IPv6 PTB handling, fixed-destination-port UDP
  registration (`usesPortAlloc`), `DontFragment`/DF socket options, and
  `ProbePayload`.
- Root package `followit.Version` as the canonical version source; release
  scripts and GoReleaser inject it via
  `-X github.com/wukgdu/followit.Version=...`.
- `Options.ShowMPLS` provenance field (JSON option snapshots only; library MPLS
  collection remains unconditional).

### Fixed

- `trace --tui` now uses an ASCII `...` pending-cell marker instead of the
  Unicode ellipsis. On Windows cmd/conhost the ellipsis has ambiguous display
  width, which could leave stale `…` cells visible after probes completed or
  timed out until the final view was reprinted on exit.

## [0.5.2] - 2026-12-21

### Added

- Configurable MTR path-rediscovery threshold:
  `MTROptions.RediscoveryThreshold` / `mtr --rediscovery-threshold` (default
  `3`, range `1..100`), with exported constants
  `followit.DefaultRediscoveryThreshold` and
  `followit.MaxRediscoveryThreshold`. A full-range rediscovery scan now waits
  for that many consecutive completed cycles without a destination response
  instead of triggering on a single transient loss; the counter resets after a
  destination response, after a rediscovery scan, and on manual reset.

### Changed

- Unified all CLI/TUI titles under `followit <command>  target (ip)  key: value ...`
  with lowercase keys, two-space field separators, and resolved target IPs:
  `trace --report`/`--stream` now begin with `followit trace` and use
  `protocol:`, `max-hops:`, `probes:` fields (matching `trace --tui`, which also
  adds `max-hops:` and `state:`); MTR report/stream titles now begin with
  `followit mtr` instead of `Target:` and use lowercase `protocol:`/`cycles:`
  (matching the MTR TUI title, which also uses `cycles:` and `state:`); ping
  headers now begin with `followit ping` and use `protocol: icmp` and
  `payload: <n> bytes` instead of `PING ...: <n> data bytes`.

### Fixed

- ICMP MPLS extension parsing now ignores the 12 reserved header bits instead
  of dropping the entire extension when a non-compliant router leaves them
  nonzero; version 2 and checksum validation remain enforced.
- Removed the deprecated `net.Error.Temporary()` read-error check; transient
  raw-socket errors are recognized via `Timeout()` and explicit retryable
  errno values (`EINTR`, `EAGAIN`, `ENOBUFS`, `ENOMEM`, `EMSGSIZE`).
- `PayloadSize` validation now matches the address family: IPv4/auto keeps the
  65507-byte maximum while explicit IPv6 (`-6/--ipv6` or `IPVersion: IPv6`)
  accepts up to 65527 bytes (the IPv6 payload-length ceiling before extension
  headers), rejecting larger values as `ErrInvalidArg`/usage errors instead of
  deferring invalid sizes to probe time. Within the limit, actual sendable
  payload can still be lower: IPv6 source fragmentation adds an 8-byte Fragment
  header (leaving at most 65519 bytes of payload data), and path MTU or platform
  limits can still produce `EMSGSIZE`.
- Windows TCP `ConnectEx` cancellation now waits at most a bounded grace period
  before detaching resource cleanup to a background goroutine, preventing a
  failed `CancelIoEx` from blocking probes/MTR cycles for the full OS connect
  timeout while still keeping the socket/event/overlapped alive until I/O ends.
- ICMP error matching and probe completion in the shared engine are now atomic
  again: MPLS extension parsing stays under the engine lock, so a probe timeout
  cannot unregister and discard an already-matched error reply in between.
- `trace --tui` title now includes the resolved target IP in parentheses
  (`followit trace  target (ip) ...`), matching `mtr --tui` and
  `trace --report`/`--stream` headers.

## [0.5.1] - 2026-12-21

### Removed

- **Breaking API change**: removed exported sentinel errors `ErrUnsupported`
  and `ErrCanceled`, which were never returned by any code path; downstream
  code that references these identifiers must remove those references.

### Fixed

- `FirstHop > MaxHops` is now rejected with `ErrInvalidArg` (and CLI exit
  code 2) instead of being silently clamped to `MaxHops`.
- MTR path rediscovery now emits a transient status snapshot
  (`MTRSnapshot.Rediscovering=true`, `Report=nil`, not counted as a cycle)
  before the full-range discovery scan starts; `mtr --stream` prints a
  `Rediscovering path after destination loss...` notice and the MTR TUI shows
  that status instead of appearing stuck with no output.
- `trace --stream --rdns` and `TraceStream`/`TraceStreamReliable` streamed
  probes/hops now wait for the responder's bounded PTR lookup before emitting
  events, so event/hop hostnames match the final result instead of always
  appearing empty on the first lookup; non-stream `Trace` still fills names
  asynchronously at the end.
- MPLS extension checksum validation now covers only the extension header and
  its length-delimited objects, ignoring any trailing padding bytes after the
  extension structure.
- `mtr --stream` no longer drops a cycle report when automatic path-length
  rediscovery resets the cycle counter to 1: non-Done cycle snapshots are
  always printed, and only the final Done snapshot is suppressed when it
  duplicates the last cycle.
- MTR TUI pause/reset keys are now ignored after the session has completed
  (and the title shows `done` rather than `paused`), avoiding a reset UI stuck
  at "Waiting for first cycle..." because the monitor's control channel is
  already closed.
- Queries and payload sizes are now bounded: `Queries` must be ≤ 100 and
  `PayloadSize` must be in 8..65507 in both library option normalization and
  CLI parsing, preventing excessive goroutine/buffer allocation (for example
  `trace -m 255 -q 100000`).
- IPv4 quoted packets in ICMP errors now reject non-first fragments (nonzero
  fragment offset), preventing fragment payload bytes from being parsed as a
  TCP/UDP/ICMP transport header and mismatched to a pending probe; first
  fragments with MF set remain accepted.

## [0.5.0] - 2026-12-20

### Added

- MPLS label stacks decoded from RFC 4884 ICMP extensions:
  - Added library `MPLSStackEntry` (`Label`, `TC`, `S`, `TTL`),
    `Probe.MPLS`, and `HopStats.MPLS` (per responder IP). Parsing is always
    active in the engine; results always expose labels when present, and
    `FormatTrace` / `FormatTraceHop` / `FormatMTRString` render them.
  - Added CLI-only `--show-mpls` for trace/MTR (default off) to control whether
    labels are shown in CLI text/stream output and selected-hop details in the
    trace/MTR TUIs; without it the CLI only hides MPLS in display copies and
    library results are unchanged.
  - Parses RFC 4884 multi-part ICMPv4/ICMPv6 Time Exceeded and Destination
    Unreachable messages, including both length-attribute offsets (32-bit words
    for IPv4, 64-bit words for IPv6) and the legacy fixed 128-octet layout, and
    RFC 4950 MPLS Label Stack Objects (Class-Num 1, C-Type 1). Validates
    extension version 2 and checksum (zero means omitted).
- The English and Chinese READMEs now open with badges, an animated terminal
  demo (`assets/demo.gif`, generated by `scripts/make_demo_gif.py`) showing
  `trace --report`, `trace --stream`, `trace --tui`, `mtr --report`, `ping`,
  and interactive MTR TUI, and a Highlights section summarizing the CLI, TUI,
  library API, privacy, and cross-platform support.

### Changed

- **Default behavior change**: `trace` now opens the interactive full-screen
  TUI by default when stdin/stdout are a TTY and there is exactly one target
  (the previous grouped text output is now `--report`). Non-TTY, piped/CI, and
  multi-target runs continue to default to grouped report output; `--report`,
  `--stream`, and `--tui` are mutually exclusive, `--stream` is unchanged, and
  general/trace help now list `--report` and mark the default modes. Scripts
  and interactive users that require the old final trace output should pass
  `--report` explicitly.
- External full-path integration tests, CI workflow, test fixtures and README
  examples now target `8.8.8.8`.
- The trace and MTR TUIs now support `m` to toggle MPLS label display at
  runtime in the selected-hop detail (initial state still follows
  `--show-mpls`); footer hints and README documentation were updated.

### Fixed

- MPLS extension parsing now caps label stacks at 32 entries and runs only
  after an ICMP error matches a pending probe, so unrelated ICMP traffic on the
  raw socket cannot trigger unbounded label allocation.
- MPLS extension parsing now uses only the first MPLS Label Stack Object and
  stops at the bottom-of-stack (`S=1`) entry, ignoring malformed extra objects
  or entries.

## [0.4.3] - 2026-12-19

### Added

- Windows full-path network integration test
  (`TestWindowsIntegrationRemotePath`) and a dedicated CI Windows step. The
  test runs multi-hop Trace and two-cycle MTR for ICMP/UDP/TCP against an
  external target supplied by `FOLLOWIT_WINDOWS_REMOTE_TARGET` (set in the
  workflow), asserting an intermediate responder and final destination are
  observed. UDP loopback tests remain explicitly skipped due the known Windows
  loopback ICMP Port Unreachable delivery limitation.
- Linux full-path network control test (`TestLinuxIntegrationRemotePath`) using
  the same shared Trace/MTR assertions as the Windows remote test, enabled in
  the Linux integration CI job with `FOLLOWIT_LINUX_REMOTE_TARGET` (set in the
  workflow); it skips locally unless the environment variable is set.
- Both external full-path tests automatically skip on GitHub-hosted runners:
  GitHub documents that Azure VMs hosting Windows runners (and Linux runners not
  using multi-cloud compute) block inbound ICMP, so ping/traceroute cannot
  receive ICMP replies or errors there. Run them on a self-hosted runner or
  local network instead.

### Changed

- `Engine.SendICMP` now builds and marshals the ICMP payload before taking the
  send lock, and serializes `SetTTL` + `WriteTo` with a per-raw-socket (per
  address family) lock instead of one engine-wide `sendMu`; IPv4 and IPv6 sends
  no longer contend with each other and the critical section is shorter.

### Fixed

- Reverse-DNS singleflight queries are no longer tied to the first caller's
  context: a canceled or shorter-deadline starter waiter does not abort or
  shorten the shared lookup for other active waiters. The shared query has its
  own resolver timeout, is canceled only after all waiters leave, and still
  skips caching canceled results.
- Fatal raw receiver read failures (`ErrReadFailed`) are now propagated
  consistently by `Trace` and `Ping`, not only MTR: `TraceResult.Err` and
  stream `EventTargetDone.Err` carry the error, and `Ping` stops scheduling new
  probes while returning the error in `PingResult.Err` (preserving per-probe /
  per-reply detail). CLI trace/ping therefore report the error and exit with
  code `1` instead of appearing successful or only showing `!E`/loss.

## [0.4.2] - 2026-12-19

### Added

- MTR automatic rediscovery when a route becomes longer: if a completed cycle
  has no destination response at all for the currently discovered destination
  TTL, the next cycle temporarily probes the full `FirstHop..MaxHops` range
  (not counted as a normal cycle or recorded in statistics). If the destination
  is confirmed at a higher TTL, accumulated statistics reset automatically and
  the cycle counter restarts at 1 before normal capped sampling resumes,
  preserving equal `Sent` across the new path; same/lower TTL rediscoveries keep
  existing statistics. Normal cycles still probe only the discovered path, and
  shorter routes keep shrinking automatically.

### Fixed

- Trace streaming sends now respect context cancellation: `EventTargetResolved`,
  `EventTargetDone`, `EventDone`, and reliable progress sends no longer block
  forever when ctx is canceled and the consumer stops draining. Channel close
  and runtime/socket cleanup still run, preventing producer and raw-socket
  leaks.
- Raw ICMP read loops no longer exit permanently and silently on the first
  non-timeout error: transient errors (timeout-separated, `Temporary`, `EINTR`,
  `EAGAIN`, `ENOBUFS`, `ENOMEM`, `EMSGSIZE`) retry with bounded backoff. A
  fatal or exhausted failure marks that address family failed with
  `ErrReadFailed`, wakes active pending probes, rejects future probes/sends,
  and closes the socket; MTR propagates it via `MTRReport.Err` / final snapshot
  `Err` and aborts instead of reporting silent all-hop timeouts/loss.
- Explicit invalid numeric flags no longer fall back silently to defaults:
  negative values (`-m -5`, `-q -1`, `--parallel -1`, `-P -1`, `-f -1`, etc.),
  explicit zero for positive-range flags (`-f 0`, `-m 0`, `-q 0`, `-i 0`,
  `-w 0`, `-P 0`, `--parallel 0`, `--payload-size 0`) and out-of-range values
  now return usage errors with exit code `2`. Library option normalization
  rejects negative `FirstHop`, `MaxHops`, `Queries`, `Timeout`, `Parallel`,
  `PayloadSize`, `Port` and negative MTR `Interval` with `ErrInvalidArg`;
  zero-valued struct fields still select defaults.
- Fixed `CONTRIBUTING.md` referencing an ignored local design document;
  contribution scope guidance now points to `README.md` and the existing public
  API/tests.
- Windows TCP probes now use an overlapped `ConnectEx` socket and cancel with
  `CancelIoEx`, waiting for the operation to complete before the owning
  goroutine closes the socket instead of calling `closesocket` from another
  goroutine during a blocking connect. Windows marks the TCP send timestamp
  immediately before `ConnectEx` so RTT excludes socket/event setup.

## [0.4.1] - 2026-12-19

### Changed

- Refined Ping confirmation heuristics: single-probe runs (`-c 1`) no longer
  prompt, while multi-probe runs keep the rate checks, and the non-sequential
  backpressure ratio check now only applies to intervals below 100ms. Widely
  spaced pings with a lowered `--max-in-flight` (for example defaults with
  `--max-in-flight 1`) no longer trigger a high-rate prompt; the warning text
  now says "high-rate or backpressured".

### Fixed

- TTL reception is now best-effort so restricted environments do not lose
  Trace/MTR/Ping: Linux/macOS raw sockets stay open with TTL `0` if
  `IP_RECVTTL` / `IPV6_RECVHOPLIMIT` cannot be enabled, Windows IPv6 Hop Limit
  socket-option failures are ignored, and Windows `ReadMsgIP`/`WSARecvMsg`
  failures fall back to plain `ReadFrom` with TTL `0` instead of stopping the
  shared read loop.

## [0.4.0] - 2026-12-19

### Added

- Ping reply TTL capture on Linux, macOS and Windows: Unix sockets enable
  `IP_RECVTTL` / `IPV6_RECVHOPLIMIT` ancillary data; Windows parses the IPv4
  header from raw sockets and requests `IPV6_HOPLIMIT` through `WSARecvMsg`.
  `PingReply.TTL` carries the received packet TTL / IPv6 Hop Limit, and `ping`
  reply lines include `ttl=<n>` when available (omitted on platforms without
  TTL support).
- `ping --sequential` / `PingOptions.Sequential`: send one ICMP echo request
  at a time, waiting for its reply or timeout before waiting the `-i` interval
  and scheduling the next request. The default remains interval-scheduled
  concurrent probes.
- Ping in-flight/backpressure and high-rate protection:
  `PingOptions.MaxInFlight` (default `32`, and `--max-in-flight`) caps
  concurrent echo probes; when all slots are busy a due send waits for a
  completion instead of launching unbounded probes or dropping requests.
  `-i/--interval` now has a `1ms` minimum. CLI runs with high-rate settings
  (interval below `10ms`, or non-sequential `timeout/interval` above
  `--max-in-flight`) print a warning and require `Continue? [y/N]`
  confirmation on a TTY before sending any probe; declining exits with code
  `1`. Non-interactive runs reject the same settings with exit code `2`
  unless `--yes` is passed.
- `EventTargetResolved` trace stream event carrying `Target` and resolved
  `Addr` before a target's probes (always delivered as a critical event, omitted
  on resolution failure). `trace --stream` now waits for resolution before
  printing its header and includes `(IP)` like `FormatTrace`; `Ctrl+C`/deadline
  interruption stops gracefully without printing a cancellation error or
  exiting `1`.

### Fixed

- Removed the raw-socket permission reminder from general CLI usage help
  (runtime permission errors already print the `sudo`/`setcap` hint), and
  changed the permission error hint to use `/path/to/followit` instead of
  `$(which followit)`, which can be empty for a local binary not in `PATH`.
- CLI help now labels the shared trace/MTR flags as `Trace/MTR common flags`
  and lists the complete ping flag set in general help (with Ping flags last),
  so `ping` no longer appears to accept unsupported trace/MTR flags such as
  `-p`, `-m`, `-q`, `-P`, `--parallel`, or `--rdns`. Updated the general help
  description and README tagline to include ping.

## [0.3.0] - 2026-12-18

### Added

- `trace --tui` interactive single-target trace TUI (requires a TTY, mutually
  exclusive with `--stream`, default trace unchanged): the table starts with
  the first TTL row and grows as higher TTLs produce probe results, and each
  probe updates its TTL/query cell as it arrives, so high-TTL results appear
  immediately without waiting for lower TTL output order. Shows pending `…`,
  timeout `*`, and error `!E`; once a probe reaches the destination, rows above
  the destination TTL are removed so the table shrinks to the discovered path.
  Supports `↑`/`↓`/`j`/`k` selection, `n` hostname/IP toggle with `--rdns`,
  `q`/`Ctrl+C`, viewport scrolling, and reprints the final TUI view after
  exit. `EventProbe` now includes `Query`, the zero-based query index within
  the TTL.
- MTR TUI now leaves the final result in terminal scrollback: after exiting
  the alternate screen it reprints the final TUI view (the last `viewString`,
  including its title, table/status and footer) to the normal screen.
- MTR TUI hop table now scrolls as a viewport when hops exceed terminal height:
  the title, footer, table header and selected-hop detail stay fixed, and the
  visible TTL rows follow the selected hop so its `>` marker remains visible.
- `followit ping [flags] <target>` subcommand and public `Ping` /
  `PingOptions` / `PingReply` / `PingResult` API: sends ICMP/ICMPv6 Echo
  requests to one target (continuous by default, or `-c/--count`),
  with `-i/--interval`, `-w/--timeout`, `-4/-6`, `--source`, and
  `--payload-size`; prints per-reply/timeout lines and a transmitted/received/
  loss/RTT min-avg-max summary. Like standard ping it exits with code `1`
  when no reply is received, and Ctrl+C prints the summary so far. Added
  `examples/ping/main.go` demonstrating the callback-based Ping API.
- `trace --stream` (single target) prints a trace header and then one classic
  traceroute line per hop in ascending TTL order as each hop's probes finish,
  with all probes for that hop on the same line (using `FormatTraceHop`).
  Higher-TTL hops that finish early are buffered until lower TTLs are emitted,
  so TTLs never appear out of order; the default grouped traceroute output
  after all probes complete is unchanged.
- `FormatTraceHop(w, hop)` renders one classic traceroute hop line using the
  same formatting rules as `FormatTrace`; `trace --stream` uses it.
- `TraceStreamReliable`, a lossless variant of `TraceStream` that delivers
  every `EventProbe`/`EventHop` instead of dropping progress events when the
  channel buffer is full; `trace --stream` uses it.
- TUI hop selection with `↑`/`↓` or `j`/`k` and a width-wrapped detail line
  below the table showing the selected TTL's complete responder list.
- Documented the delivery difference between `TraceStream` and
  `TraceStreamReliable` and added `examples/stream/main.go` using
  `TraceStreamReliable` with `FormatTraceHop`.

### Changed

- TUI Host cells now show `primary +N` for hops with multiple responders
  (ECMP) instead of a comma-separated list that could be truncated, keeping
  the `+N` count visible when the primary label is shortened. The Host column
  shrinks with the terminal width so all statistics columns remain visible on
  narrow terminals; `--report` and `--stream` text tables keep the existing
  comma-separated host format.
- Split release tooling into a separate tag-triggered
  `.github/workflows/release.yml` workflow; CI tests now run only on `main`
  pushes and pull requests, so pushing a version tag no longer reruns the
  entire test matrix. The release workflow does not verify CI status by
  itself; push `main`, wait for CI, then push the tag.

## [0.2.0] - 2026-12-17

### Fixed

- TCP probes now bind each socket to source IP with port 0 (in
  `net.Dialer.Control` before Go's non-blocking connect on Unix/macOS, and on
  a manual winsock socket with blocking connect on Windows), read the
  kernel-assigned local port via `getsockname`, register the pending tuple
  before connect starts, and retry with a fresh socket on `EADDRINUSE`,
  Windows `WSAEACCES` (excluded/reserved ranges), or per-engine port
  quarantine conflicts; the fixed 40000–60000 allocator is removed and
  released source ports remain quarantined per engine. On Windows loopback
  targets the fast-fail TCP RTO option is enabled so a closed loopback port is
  reported promptly as refused instead of timing out.
- ICMP Echo Reply validation now requires a per-engine random 4-byte payload
  token instead of the fixed magic, making accidental cross-engine matching
  negligible even if 16-bit Echo IDs collide. The monotonically increasing
  32-bit ICMP probe key also starts at a random per-engine value.

### Added

- macOS CI job now runs the real-socket loopback integration tests under
  `sudo` (ICMP/UDP/TCP Trace, MTR, MTRStream, and concurrent same-target
  traces); these tests pass on the macOS CI runner and skip with the OS error
  if raw sockets are unavailable locally.

### Documentation

- Documented the UDP/TCP quoted-header matching dependency on NAT/middlebox
  translation of embedded ICMP error payloads (RFC 5508-style behavior) and
  the fail-closed timeout behavior on non-conforming middleboxes.

## [0.1.1] - 2026-12-16

### Fixed

- Isolated concurrent `Trace`/`MTR` engines and processes: UDP binds a unique
  local source port (kept open while pending) and matches the quoted
  `(source port, destination port, target IP)` tuple; TCP starts its source
  port allocator at a randomized offset in 40000–60000 and retries the next
  port on `EADDRINUSE`.
- MTR cancels/skips queued and in-flight probes above the discovered
  destination TTL within the same cycle.
- MTR processes Pause/Resume/Reset during interval waits; monitor control
  commands are queued in order instead of being dropped when the buffer fills.
- `Trace`, `TraceStream` and `MTR` return empty results for empty target lists
  without opening raw sockets.

### Added

- Windows real-socket loopback integration tests (`integration_windows_test.go`)
  and their CI step, with explicit skips when raw sockets are unavailable or
  Windows loopback UDP does not deliver ICMP Port Unreachable to the raw socket.
- `scripts/release-notes.sh` extracts the matching `CHANGELOG.md` section; the
  tag-triggered CI release job passes it to GoReleaser via `--release-notes`.
- `make goreleaser`; manual `scripts/release.sh` and GoReleaser now both build
  the same archive layout into `dist/`.
- The tag-triggered GoReleaser release job runs in `ci.yml` after all test jobs
  and publishes the GitHub Release.

### Changed

- Documentation updates for release workflow, release notes, multi-instance
  concurrency limits, Linux `sudo` `secure_path`, and Windows experimental
  status.

## [0.1.0] - 2026-12-16

Initial public release.

### Added

- Embeddable root package `github.com/wukgdu/followit` with `Trace`,
  `TraceStream`, `MTR`, `MTRStream`, `NewMTRMonitor`, `FormatTrace`,
  `FormatMTR` and `FormatMTRString`.
- ICMP/ICMPv6, UDP and TCP probing over IPv4 and IPv6 with shared raw ICMP
  receivers, protocol-specific pending indexes and accurate reply matching:
  - random 16-bit ICMP Echo ID, monotonic key/sequence, payload key+magic
    validation;
  - engine-wide UDP destination port allocation, unique OS-bound local UDP
    source ports held open while pending, and `(source port, destination port,
    target IP)` tuple matching so concurrent engines/processes do not
    cross-match replies; target-only Port Unreachable arrival detection;
  - per-probe unique TCP local source ports with randomized per-engine start
    in 40000–60000, `EADDRINUSE` retry on the next port, `(source port,
    destination port, target IP)` tuple matching and source-port quarantine.
- Concurrent multi-target, multi-TTL probing bounded by a global `Parallel`
  limit, plus a traditional `Sequential` hop-by-hop mode; paths truncate at
  the lowest destination TTL.
- MTR sampling: the first cycle schedules the full range and cancels/skips
  higher-TTL probes as soon as a destination is observed within the cycle;
  later cycles probe the discovered path so every hop's `Sent` matches;
  cumulative per-hop statistics
  (Sent/Recv/Loss%/Last/Avg/Best/Worst/StDev, stable sorted hosts) with deep-
  copied cycle snapshots and cancellation-safe final `Done` snapshot.
- Optional asynchronous reverse DNS with cache and singleflight, disabled by
  default (zero queries unless explicitly enabled).
- CLI (`cmd/followit`) built on Go's standard `flag` package: `trace`, `mtr`,
  `version`, `help`; short/long flag aliases; `flags must precede targets`
  validation; exit codes `0`/`1`/`2`; signal-aware cancellation; MTR
  `--report`/`--stream`/`--tui` mode selection.
- Bubble Tea v2 single-target MTR TUI (`internal/tui`) with alternate screen,
  resize-safe table rendering, and keys `q`/`Ctrl+C` (quit), `p`/space
  (pause/resume), `r` (reset), `n` (hostname/IP toggle).
- Unit tests across all packages (engine matching/lifecycle, allocators,
  quoted-packet parsing, probe flows, MTR runner/controls, rDNS cache and
  singleflight, formatting, CLI parsing, TUI model), fuzz target
  `FuzzExtractQuoted`, and build-tagged loopback + Linux 2-hop netns
  integration tests including 20x repeated concurrent TCP regression checks
  and concurrent same-target `Trace` calls covering multiple engines; a
  Windows-only `//go:build integration && windows` loopback suite
  (ICMP/UDP/TCP Trace, MTR, optional IPv6, concurrent traces; on
  `windows-latest` ICMP/TCP pass while UDP loopback skip documents that local
  ICMP Port Unreachable was not delivered to the raw socket) and a
  `workflow_dispatch`-triggered step in the CI Windows job to run it on
  `windows-latest`.
- CI workflow using `go-version-file: go.mod` with Linux, macOS and Windows
  jobs, cross-compilation, and Linux loopback + 2-hop netns integration tests;
  the Windows job also runs the Windows real-socket loopback tests.
- Release tooling: `scripts/release.sh` builds cross-platform archives and
  SHA-256 checksums locally; a tag-triggered CI `release` job runs GoReleaser
  v2 after all test jobs pass and publishes the GitHub Release.
- Release notes: the release job extracts the matching version section from
  `CHANGELOG.md` with `scripts/release-notes.sh` and passes it to GoReleaser
  via `--release-notes`.
- MIT license, README, CHANGELOG, NOTICE, CONTRIBUTING and an example program.
