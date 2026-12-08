#!/usr/bin/env bash
# Copyright 2026 Datum Cloud, Inc.
#
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail

image="${1:?usage: check-image.sh IMAGE}"
scratch=$(mktemp -d)
trap 'rm -f -- "$scratch/connect-cni" "$scratch/connect-cnid"; rmdir -- "$scratch"' EXIT

container=(docker run --rm --network none)
"${container[@]}" -e CNI_COMMAND=VERSION --entrypoint /usr/local/bin/connect-cni "$image" |
  jq -e '.supportedVersions == ["1.0.0", "1.1.0"]' >/dev/null

help_status=0
help=$("${container[@]}" --entrypoint /usr/local/bin/connect-cnid "$image" --help 2>&1) || help_status=$?
if [[ "$help_status" != 2 || "$help" != *'usage: connect-cnid'* ]]; then
  printf 'Unexpected daemon help result (%s):\n%s\n' "$help_status" "$help" >&2
  exit 1
fi

"${container[@]}" --entrypoint /bin/sh "$image" -ec '
  /usr/local/bin/connect-cnid install-cni /tmp/cni/bin >/dev/null
  cmp /usr/local/bin/connect-cni /tmp/cni/bin/connect-cni
  test -x /tmp/cni/bin/connect-cni
  test -s /usr/share/doc/connect-cni/LICENSE
  test -s /usr/share/doc/connect-cni/NOTICE
'
"${container[@]}" --entrypoint /bin/tar "$image" -C /usr/local/bin -cf - connect-cni connect-cnid |
  tar -xf - -C "$scratch"
for program in connect-cni connect-cnid; do
  elf=$(readelf -W -l -d "$scratch/$program")
  if grep -Eq 'INTERP|\(NEEDED\)' <<<"$elf"; then
    echo "$program has a dynamic loader or shared-library dependency" >&2
    exit 1
  fi
done
