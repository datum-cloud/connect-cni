#!/usr/bin/env bash
# Copyright 2026 Datum Cloud, Inc.
#
# SPDX-License-Identifier: Apache-2.0
#
# Run against a disposable cluster with the DaemonSet and Multus example
# already installed. Restarts the test node's daemon and deletes the example pods.
set -euo pipefail

if [[ $# != 2 ]]; then
  echo "Usage: $0 TEST_KUBE_CONTEXT VPC_IPV6_TARGET" >&2
  exit 2
fi

kube=(kubectl --context "$1" --request-timeout=20s)
target=$2
pods=(shared-1 shared-2 dedicated-1)
wait_seconds="${CONNECT_CNI_SMOKE_RECONCILE_WAIT:-35}"

"${kube[@]}" -n team-a wait --for=condition=Ready --timeout=180s pods "${pods[@]}"
node=$("${kube[@]}" -n team-a get pod "${pods[0]}" -o jsonpath='{.spec.nodeName}')
for pod in "${pods[@]}"; do
  [[ $("${kube[@]}" -n team-a get pod "$pod" -o jsonpath='{.spec.nodeName}') == "$node" ]] ||
    { echo "The example pods must share one eligible node" >&2; exit 1; }
done

ready_daemon() {
  "${kube[@]}" -n connect-cni get pods -l app.kubernetes.io/name=connect-cnid \
    --field-selector "spec.nodeName=$node" -o json |
    jq -er '.items[] | select(.metadata.deletionTimestamp == null)
      | select(any(.status.conditions[]?; .type == "Ready" and .status == "True"))
      | .metadata.name'
}

snapshot() {
  for pod in "${pods[@]}"; do
    "${kube[@]}" -n team-a exec "$pod" -- ip -6 addr show dev net1 |
      awk '$1 == "inet6" && $0 ~ /scope global/ {sub(/\/.*/, "", $2); print $2; found++} END {if (found != 1) exit 1}'
  done
}

traffic() {
  for pod in "${pods[@]}"; do
    "${kube[@]}" -n team-a exec "$pod" -- ping6 -I net1 -c 3 -W 3 "$target"
  done
}

daemon=$(ready_daemon)
before=$(snapshot)
addresses=$(jq -Rn '[inputs]' <<<"$before")
inspect=$("${kube[@]}" -n connect-cni exec "$daemon" -- connect-cni inspect)
jq -e --argjson addrs "$addresses" '
  [.attachments[] | select(.address as $a | $addrs | index($a))] as $test
  | ($test | length) == 3
    and ([$test[] | select(.mode == "attachment")] | length) == 1
    and ([$test[] | select(.mode == "node")] | length) == 2
    and ([$test[] | select(.mode == "node").tunnel] | unique | length) == 1
' <<<"$inspect" >/dev/null
tunnel=$(jq -er --argjson addrs "$addresses" '
  [.attachments[] | select(.mode == "node") | select(.address as $a | $addrs | index($a)).tunnel] | unique[]
' <<<"$inspect")
leases=$(jq -er --argjson addrs "$addresses" --arg tunnel "$tunnel" '
  (.attachments[] | select(.mode == "attachment") | select(.address as $a | $addrs | index($a))),
  (.tunnels[] | select(.key == $tunnel))
  | "/var/lib/connect-cni/leases/\(.profile)/\(.connector)"
' <<<"$inspect")

traffic
sleep "$wait_seconds"
traffic

"${kube[@]}" -n connect-cni delete pod "$daemon" --wait=true --timeout=120s
replacement=
for ((attempt = 0; attempt < 60; attempt++)); do
  if replacement=$(ready_daemon); then break; fi
  sleep 3
done
[[ -n "$replacement" && "$replacement" != "$daemon" ]]
[[ $(snapshot) == "$before" ]]
traffic
sleep "$wait_seconds"
traffic

"${kube[@]}" -n team-a delete pod "${pods[@]}" --wait=true --timeout=120s
for ((attempt = 0; attempt < 30; attempt++)); do
  inspect=$("${kube[@]}" -n connect-cni exec "$replacement" -- connect-cni inspect)
  if jq -e --argjson addrs "$addresses" --arg tunnel "$tunnel" '
    all(.attachments[]; .address as $a | $addrs | index($a) | not)
    and all(.tunnels[]; .key != $tunnel)
  ' <<<"$inspect" >/dev/null; then
    while IFS= read -r lease; do
      "${kube[@]}" -n connect-cni exec "$replacement" -- sh -ec 'test ! -e "$1"' sh "$lease"
    done <<<"$leases"
    echo "Kubernetes smoke test passed"
    exit 0
  fi
  sleep 3
done
echo "The example attachments or their shared tunnel were not cleaned up" >&2
exit 1
