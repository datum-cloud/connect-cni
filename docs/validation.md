# Validation

## Checks

| Check | Coverage |
| --- | --- |
| `task ci` | Formatting, Clippy, unit tests, NOTICE drift, dependency and license checks. |
| `task msrv` | Build check on the minimum Rust version in `Cargo.toml`. |
| `task test:ns` | Linux user, network, and mount namespaces with the SDK contract 0.1 conformance provider. Exercises CNI 1.0/1.1 protocol paths, dedicated and shared traffic, lease and route policy, namespace disappearance, crash recovery, and provider assignment changes. Requires `unshare`, unprivileged user namespaces, `jq`, and `/dev/net/tun`. |
| `task image`, `task image:check`, `task manifests` | Container build, static ELF and executable checks, and Kubernetes manifest rendering. GitHub CI runs the image checks on native Linux amd64 and arm64. |
| `task test:kubernetes` | Deployment smoke test on a disposable containerd cluster with thick Multus and a reachable provider. Verifies both modes keep their addresses and traffic across reconcile intervals and a daemon pod replacement. |
| `task test:live` | Both modes against a real provider, without Kubernetes. |

Use `task tools` to install the CI tools. Run `task notice` after changing
dependencies. The namespace tests write the shared-prefix routing evidence
to `target/evidence/prefix-routing-local.json`.

## Kubernetes smoke test

Install the DaemonSet and the example workloads per the
[quickstart](../README.md#install-on-kubernetes), with one eligible node in
the disposable test cluster. Supply an IPv6 address reachable through the
example profiles that answers ICMPv6. The test replaces that node's daemon
pod and deletes the three example workload pods. It waits 35 seconds at
each reconciliation check by default. Increase
`CONNECT_CNI_SMOKE_RECONCILE_WAIT` if the daemon's reconcile interval is
longer than 30 seconds.

```sh
task test:kubernetes -- <test-kube-context> <vpc-ipv6-target>
```

Earlier development verified ADD through thick Multus in kind. The exact
Kubernetes, containerd, and Multus versions were unrecorded. For a rollout
smoke result, record the Kubernetes version, the node's
`status.nodeInfo.containerRuntimeVersion`, the Multus image tag or digest,
and the connect-cni image digest. The manifest's supported mount layout is
containerd with `/run/netns` plus thick Multus with access to the host's
socket and CNI binaries.

## Live provider test

Copy [`.env.example`](../.env.example) to `.env`, fill in the settings, and
export them. Keep grant files in the directory referenced by
`CONNECT_CNI_LIVE_DIR`, outside the checkout. The runner needs `pasta`
(passt), `unshare`, `jq`, and a target that answers ICMPv6.

```sh
set -a
. ./.env
set +a
task test:live
```

The test attaches two workloads to a shared tunnel and a third to its own
tunnel. It checks traffic and cleans up through the plugin. Observations go
to `target/evidence/live-traffic.json`.

Run against a staging cell on 2026-12-08: every pod reached the target in
both modes, over HTTP/3 and HTTP/2. The shared pods used the second and
third addresses of the tunnel's /96, not its client address, so the
provider routes the whole assigned prefix, as shared mode requires. Some
HTTP/3 runs lost echo replies before they reached the SDK, on two
connectors at once; HTTP/2 runs on the same connectors lost none.

Not yet shown against a real provider: `Replaced` (contract 0.2). The
conformance provider cannot signal it at 0.1, and the daemon relies on
exclusive connector leases instead.

