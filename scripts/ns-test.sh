#!/usr/bin/env bash
# Copyright 2026 Datum Cloud, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
# Runs the namespace integration tests inside a new user, network and mount
# namespace, so they need no host privileges and change nothing on the host.
#
#   scripts/ns-test.sh [test-target ...] [-- test-args]
#
# With no target it runs the local integration tests.
set -euo pipefail

cd "$(dirname "$0")/.."

targets=()
while [[ $# -gt 0 && "$1" != "--" ]]; do
  targets+=("$1")
  shift
done
[[ "${1:-}" == "--" ]] && shift

if [[ ${#targets[@]} -eq 0 ]]; then
  build_args=(--tests)
else
  build_args=()
  for t in "${targets[@]}"; do build_args+=(--test "$t"); done
fi

# Build outside the namespace (it has no network), then list the binaries.
bins_output=$(
  cargo test --locked "${build_args[@]}" --no-run --message-format=json-render-diagnostics |
    jq -r 'select(.reason == "compiler-artifact" and .profile.test == true and .target.kind == ["test"] and .target.name != "live") | .executable // empty'
)
if [[ -z "$bins_output" ]]; then
  echo "No namespace test binaries found" >&2
  exit 1
fi
mapfile -t bins <<<"$bins_output"
cargo build --locked --bins

status=0
for bin in "${bins[@]}"; do
  echo "== $(basename "$bin")"
  unshare --user --map-root-user --net --mount \
    env CONNECT_CNI_NS_TESTS=1 CONNECT_CNI_BIN_DIR="$PWD/target/debug" "$bin" "$@" || status=1
done
exit $status
