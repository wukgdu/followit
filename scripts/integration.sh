#!/usr/bin/env bash
# One-command Linux integration test runner for followit.
#
# It re-executes itself inside an unprivileged user+network namespace when
# `unshare -rn` is available (or uses the current root privileges). It runs the
# loopback integration tests, then builds a client -> router -> target 2-hop
# veth topology in child network namespaces and runs the netns tests.
set -euo pipefail
# Resolve the repository root from this script's absolute path so the tests do
# not depend on the caller's working directory or how $0 was invoked (sudo,
# env, a relative path, or a re-exec through unshare).
script_path="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/$(basename -- "${BASH_SOURCE[0]}")"
repo_root="$(cd -- "$(dirname -- "$script_path")/.." && pwd -P)"
cd "$repo_root"

if [[ "${FOLLOWIT_INTEGRATION_NS:-}" != "1" ]]; then
  if [[ "$(id -u)" -eq 0 ]]; then
    # Already root (for example via sudo in CI): run directly instead of
    # re-executing inside a user namespace. A root process inside a fresh user
    # namespace can lose DAC override on CI workspace directories owned by the
    # runner user, which would make bash fail to read this script.
    export FOLLOWIT_INTEGRATION_NS=1
  elif command -v unshare >/dev/null 2>&1 && unshare -rn true 2>/dev/null; then
    exec unshare -rn env FOLLOWIT_INTEGRATION_NS=1 bash "$script_path" "$@"
  else
    echo "SKIP integration tests: need 'unshare -rn' or root privileges" >&2
    exit 0
  fi
fi

if ! command -v go >/dev/null 2>&1; then
  echo "go toolchain not found" >&2
  exit 1
fi

ip link set lo up

echo "==> Repository: $repo_root"
cd "$repo_root"

echo "==> Loopback integration tests"
go test -tags integration -race -count=1 -timeout 120s -run 'TestIntegrationLoopback|TestIntegrationConcurrentTraces|TestIntegrationEngineLifecycle' -v .

if ! unshare -n true 2>/dev/null; then
  echo "SKIP netns integration tests: unshare -n is not permitted in this environment" >&2
  exit 0
fi

echo "==> Setting up 2-hop Linux netns topology"
topology_cleanup() {
  if [[ -n "${RPID:-}" ]]; then kill "$RPID" 2>/dev/null || true; fi
  if [[ -n "${TPID:-}" ]]; then kill "$TPID" 2>/dev/null || true; fi
}

# Create router and target namespaces as long-lived sleep processes, then move
# veth ends into them. Works inside `unshare -rn` without mounting /run/netns.
unshare -n sleep 600 &
RPID=$!
unshare -n sleep 600 &
TPID=$!
trap topology_cleanup EXIT
sleep 0.2

ip link add veth-c type veth peer name veth-r
ip link set veth-r netns "$RPID"
ip link add veth-r2 type veth peer name veth-t
ip link set veth-r2 netns "$RPID"
ip link set veth-t netns "$TPID"

# Client namespace (current).
ip addr add 10.0.0.2/24 dev veth-c
ip addr add fd00::2/64 dev veth-c nodad
ip link set veth-c up
ip route add default via 10.0.0.1 dev veth-c
ip -6 route add default via fd00::1 dev veth-c

# Router namespace.
nsenter -t "$RPID" -n bash -euo pipefail -c '
  ip link set lo up
  ip link set veth-r up
  ip link set veth-r2 up
  ip addr add 10.0.0.1/24 dev veth-r
  ip addr add 10.0.1.1/24 dev veth-r2
  ip addr add fd00::1/64 dev veth-r nodad
  ip addr add fd00:1::1/64 dev veth-r2 nodad
  sysctl -q -w net.ipv4.ip_forward=1
  sysctl -q -w net.ipv4.icmp_ratelimit=0 || true
  sysctl -q -w net.ipv4.icmp_ratemask=0 || true
  sysctl -q -w net.ipv6.conf.all.forwarding=1
  sysctl -q -w net.ipv6.icmp.ratelimit=0 || true
  sysctl -q -w net.ipv6.icmp.ratemask=0 || true
'

# Target namespace.
nsenter -t "$TPID" -n bash -euo pipefail -c '
  ip link set lo up
  ip link set veth-t up
  ip addr add 10.0.1.2/24 dev veth-t
  ip addr add fd00:1::2/64 dev veth-t nodad
  ip route add default via 10.0.1.1 dev veth-t
  ip -6 route add default via fd00:1::1 dev veth-t
  sysctl -q -w net.ipv4.icmp_ratelimit=0 || true
  sysctl -q -w net.ipv4.icmp_ratemask=0 || true
  sysctl -q -w net.ipv6.icmp.ratelimit=0 || true
  sysctl -q -w net.ipv6.icmp.ratemask=0 || true
'

# Warm up neighbor/NDP caches on both links when ping is available so the
# first probe of a test is not dropped while address resolution runs.
if command -v ping >/dev/null 2>&1; then
  ping -c 1 -W 1 10.0.0.1 >/dev/null 2>&1 || true
  ping -c 1 -W 1 10.0.1.2 >/dev/null 2>&1 || true
  ping -6 -c 1 -W 1 fd00:1::2 >/dev/null 2>&1 || true
fi

sleep 0.2

echo "==> 2-hop netns integration tests"
FOLLOWIT_INTEGRATION_ROUTER_V4=10.0.0.1 \
FOLLOWIT_INTEGRATION_TARGET_V4=10.0.1.2 \
FOLLOWIT_INTEGRATION_ROUTER_V6=fd00::1 \
FOLLOWIT_INTEGRATION_TARGET_V6=fd00:1::2 \
  go test -tags integration -race -count=1 -timeout 180s -run TestIntegrationNetns -v .

echo "==> Integration tests passed"
