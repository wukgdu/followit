# Contributing to followit

Thanks for helping improve followit. Please keep changes focused, clean-room
and consistent with the documented scope in `README.md` and the existing
public API/tests.

## Ground rules

- Do not copy source code, comments, strings or file structures from other
  traceroute/MTR projects. Implement from public protocol documentation and
  your own design.
- Keep the root package and core internals (`internal/engine`,
  `internal/probe`, `internal/mtr`, `internal/rdns`) free of HTTP clients,
  telemetry, update checks and system command execution.
- Reverse DNS must remain opt-in and off by default; never block the probe hot
  path on DNS.
- TUI code lives only in `internal/tui` and consumes only the public root
  package API. The CLI must keep using the standard library `flag` package.
- Every option/flag must be implemented and covered by tests; avoid dead
  fields and helpers.
- Add Go doc comments for exported identifiers.

## Development checks

```bash
gofmt -w .
go vet ./...
go test ./...
go test -race ./...
go test -cover ./...
go test -fuzz=FuzzExtractQuoted ./internal/engine -fuzztime=10s
```

Linux integration tests (loopback + 2-hop netns topology):

```bash
make test-integration
```

The script uses `unshare -rn` when available or root, and skips cleanly with a
message when it lacks the required privileges.

Release archives and checksums are generated with `./scripts/release.sh [version]`
or `make release VERSION=v0.4.3`; artifacts are written to the git-ignored
`dist/` directory with the same target/archive/docs layout as `.goreleaser.yml`
(linux/darwin amd64+arm64, windows/amd64, `checksums.txt`). Alternatively,
`make goreleaser` runs `goreleaser release --clean` using `.goreleaser.yml` and
also writes to `dist/` (use `make goreleaser GORELEASER_FLAGS="--snapshot"` for
an unpublished local snapshot); a real release expects a clean tagged work tree
and `GITHUB_TOKEN`. CI runs on pushes to `main` and pull requests. Pushing a
`v*` tag triggers the separate `.github/workflows/release.yml` workflow (release
only; it does not re-run tests or independently verify CI status), so push
`main`, wait for CI to pass, then push the tag. The release job runs
`scripts/release-notes.sh` to extract the version section from `CHANGELOG.md`
and passes it to GoReleaser with `--release-notes`, so update `CHANGELOG.md`
before tagging a release.

## CI expectations

- CI reads the Go version solely from `go.mod`.
- Linux: vet, race tests with coverage, build; integration job runs loopback,
  2-hop netns, and an external-target full-path step (workflow sets
  `FOLLOWIT_LINUX_REMOTE_TARGET=8.8.8.8`, auto-skips on GitHub-hosted runners
  because inbound ICMP is blocked).
- macOS: vet, race tests, build.
- Windows: unit tests, build, loopback raw-socket integration, and an
  external-target full-path step (workflow sets
  `FOLLOWIT_WINDOWS_REMOTE_TARGET=8.8.8.8`, auto-skips on GitHub-hosted runners
  because inbound ICMP is blocked).
- Cross-compilation for Linux, macOS and Windows targets.
- Coverage targets: core logic >= 80%, repository overall >= 70%.

## Pull requests

Describe what changed and why, mention user-visible behavior or flag changes,
and include tests for new behavior and bug fixes. For protocol/parsing changes,
add malformed inputs and fuzz seeds. For engine/matching changes, add unit
tests for mismatches and late/duplicate packets, and run the integration
script when possible.
