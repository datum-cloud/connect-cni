#!/usr/bin/env bash
# Copyright 2026 Datum Cloud, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
# Runs the live traffic test (tests/live.rs) against a real MASQUE provider,
# without host privileges: pasta gives it a user and network namespace with
# a route out, and unshare a mount namespace for the namespaces it creates.
# Set the CONNECT_CNI_LIVE_* variables tests/live.rs lists first.
#
#   scripts/live-test.sh [-- test-args]
set -euo pipefail

cd "$(dirname "$0")/.."
if [[ "${1:-}" == "--" ]]; then shift; fi

bin=$(
  cargo test --locked --test live --no-run --message-format=json 2>/dev/null |
    jq -r 'select(.reason == "compiler-artifact" and .profile.test == true and .target.kind == ["test"]) | .executable'
)
cargo build --locked --bins

# With its output redirected to a regular file, pasta runs nothing and exits
# 0; through a pipe it runs the command and returns its status (pipefail).
pasta --config-net --quiet -- \
  unshare --mount \
  env CONNECT_CNI_NS_TESTS=1 CONNECT_CNI_LIVE=1 CONNECT_CNI_BIN_DIR="$PWD/target/debug" \
  "$bin" --nocapture "$@" 2>&1 | cat
