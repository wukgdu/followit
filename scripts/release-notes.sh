#!/usr/bin/env bash
# Extract a version's section from CHANGELOG.md for use as GitHub Release notes.
#
# Usage: scripts/release-notes.sh <tag-or-version> <output-file>
#
# Examples:
#   scripts/release-notes.sh v0.5.2 /tmp/followit-notes.md
#   CHANGELOG_FILE=CHANGELOG.md scripts/release-notes.sh 0.5.2 notes.md
set -euo pipefail

if [[ $# -ne 2 ]]; then
  echo "usage: $0 <tag-or-version> <output-file>" >&2
  exit 2
fi

raw_version="$1"
out_file="$2"
changelog="${CHANGELOG_FILE:-CHANGELOG.md}"
version="${raw_version#v}"

if [[ ! "$version" =~ ^[0-9A-Za-z._+-]+$ ]]; then
  echo "release-notes: invalid version '$raw_version'" >&2
  exit 2
fi
if [[ ! -f "$changelog" ]]; then
  echo "release-notes: changelog not found: $changelog" >&2
  exit 1
fi

tmp_file=$(mktemp)
cleanup() { rm -f "$tmp_file"; }
trap cleanup EXIT

if ! awk -v want="$version" '
  function trim(s) {
    sub(/^[[:space:]]+/, "", s)
    sub(/[[:space:]]+$/, "", s)
    return s
  }
  /^##[[:space:]]/ {
    if (found) exit
    line = $0
    sub(/^##[[:space:]]+/, "", line)
    line = trim(line)
    if (substr(line, 1, 1) == "[") {
      line = substr(line, 2)
      idx = index(line, "]")
      if (idx > 0) {
        line = substr(line, 1, idx - 1)
      } else {
        split(line, parts, /[[:space:]]+/)
        line = parts[1]
      }
    } else {
      split(line, parts, /[[:space:]]+/)
      line = parts[1]
    }
    sub(/^v/, "", line)
    if (line == want) {
      found = 1
      next
    }
    next
  }
  found {
    count++
    lines[count] = $0
    if ($0 !~ /^[[:space:]]*$/) {
      if (!first) first = count
      last = count
    }
  }
  END {
    if (!found) exit 3
    if (first) {
      for (i = first; i <= last; i++) print lines[i]
    }
  }
' "$changelog" > "$tmp_file"; then
  echo "release-notes: no section for version '$version' in $changelog" >&2
  exit 1
fi

if [[ ! -s "$tmp_file" ]]; then
  echo "release-notes: empty section for version '$version' in $changelog" >&2
  exit 1
fi

tmp_dir=$(dirname -- "$out_file")
mkdir -p "$tmp_dir"
cp "$tmp_file" "$out_file"
echo "release-notes: wrote notes for $version to $out_file"
