#!/usr/bin/env bash
# Build cross-platform followit release archives and checksums into dist/.
#
# Usage:
#   ./scripts/release.sh [version]
#
# version may be "0.5.0" or "v0.5.0"; when omitted, the script tries the exact
# current git tag, then the latest git tag, then the default Version in
# internal/cli/cli.go.
set -euo pipefail

cd "$(dirname "$0")/.."
repo_root="$PWD"
outdir="$repo_root/dist"
version="${1:-${VERSION:-}}"

if [[ -z "$version" ]]; then
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    version=$(git describe --tags --exact-match 2>/dev/null || git describe --tags --abbrev=0 2>/dev/null || true)
  fi
fi
if [[ -z "$version" ]]; then
  version=$(sed -n 's/^var Version = "\(.*\)"/\1/p' internal/cli/cli.go | head -n 1)
fi
version="${version#v}"
if [[ ! "$version" =~ ^[0-9A-Za-z._+-]+$ ]]; then
  echo "release: invalid version '$version'" >&2
  exit 1
fi

if ! command -v go >/dev/null 2>&1; then
  echo "release: go toolchain not found" >&2
  exit 1
fi
if ! command -v tar >/dev/null 2>&1; then
  echo "release: tar not found" >&2
  exit 1
fi
if ! command -v zip >/dev/null 2>&1; then
  echo "release: zip is required for the Windows archive" >&2
  exit 1
fi

sha256_tool=()
if command -v sha256sum >/dev/null 2>&1; then
  sha256_tool=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then
  sha256_tool=(shasum -a 256)
else
  echo "release: need sha256sum or shasum to generate checksums" >&2
  exit 1
fi

targets=(
  "linux amd64"
  "linux arm64"
  "darwin amd64"
  "darwin arm64"
  "windows amd64"
)
docs=(
  LICENSE
  README.md
  README.zh-CN.md
  CHANGELOG.md
  NOTICE
)

wrapper_dir=$(mktemp -d)
cleanup() { rm -rf "$wrapper_dir"; }
trap cleanup EXIT

rm -rf "$outdir"
mkdir -p "$outdir"

archives=()
for target in "${targets[@]}"; do
  read -r goos goarch <<<"$target"
  name="followit_${version}_${goos}_${goarch}"
  stage="$wrapper_dir/$name"
  mkdir -p "$stage"

  bin="followit"
  if [[ "$goos" == "windows" ]]; then
    bin="followit.exe"
  fi

  echo "==> building ${goos}/${goarch}"
  CGO_ENABLED=0 GOOS="$goos" GOARCH="$goarch" \
    go build -trimpath \
    -ldflags "-s -w -X github.com/wukgdu/followit/internal/cli.Version=${version}" \
    -o "$stage/$bin" ./cmd/followit

  cp "${docs[@]}" "$stage/"

  if [[ "$goos" == "windows" ]]; then
    (cd "$stage" && zip -qr "$outdir/${name}.zip" "${docs[@]}" "$bin")
    archives+=("${name}.zip")
  else
    (cd "$stage" && tar -czf "$outdir/${name}.tar.gz" "${docs[@]}" "$bin")
    archives+=("${name}.tar.gz")
  fi
done

echo "==> writing checksums"
(
  cd "$outdir"
  printf '%s\n' "${archives[@]}" | LC_ALL=C sort | while IFS= read -r archive; do
    "${sha256_tool[@]}" "$archive"
  done > checksums.txt
)

echo "==> release artifacts in $outdir"
ls -lh "$outdir"
cat "$outdir/checksums.txt"
