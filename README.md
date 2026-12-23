# connect-cni

connect-cni gives Linux workloads running outside Datum a secondary IPv6
interface on a Galactic VPC. It has two parts:

- `connect-cni`, a CNI interface plugin (spec 1.0 and 1.1) that a container
  runtime or Multus runs for each attachment. It holds no state and no
  credentials. It forwards each request to the node daemon.
- `connect-cnid`, a node daemon that owns tunnels, connector leases, the
  journal and kernel state. It runs tunnels with the native Rust
  `datum-connect` SDK.

The plugin and daemon talk over a Unix socket, by default
`/run/connect-cni/connect-cnid.sock`. The plugin opens `CNI_NETNS` and passes
the namespace descriptor to the daemon. The daemon verifies that it can
reopen the runtime path for recovery and cleanup.

> [!WARNING]
> Pre-release. No image has been published yet: until the first release,
> build one locally (see [Build and load a local image](docs/example.md#build-and-load-a-local-image)).
> See the [validation matrix](docs/validation.md) for coverage and known
> limits.

## Modes

A connection profile picks one of two modes.

| | `attachment` (dedicated) | `node` (shared) |
| --- | --- | --- |
| Tunnel | one per attachment | one per profile revision per node |
| Connector | one leased per attachment | one leased per tunnel |
| TUN device | in the pod, as the CNI `ifname` | `ctun0` in a routing namespace the daemon owns |
| Pod interface | the TUN itself | a veth to the routing namespace |
| Pod address | the tunnel's client address (prefix + 1) | one /128 per member from the tunnel's prefix |
| Isolation | separate tunnel | source check, plus optional member-to-member deny |

In shared mode the routing namespace forwards between members' veths and
`ctun0`. Policy rules on each member's veth accept only that member's
address as source, so one member cannot spoof another or the client address.
With `localForwarding: deny` (the default) members also cannot reach each
other through the routing namespace. The last member's DEL stops the tunnel.

## Pinned dependency

`datum-connect` comes from
[`datum-cloud/connect-rust`](https://github.com/datum-cloud/connect-rust) at
revision `66f97eb996700c65623b13f3801699aa30b65aa0` (SDK contract 0.1),
pinned by git revision in `Cargo.toml` and locked in `Cargo.lock`. The test
suite uses `datum-connect-conformance` from the same revision.

## Install on Kubernetes

- [Quickstart](docs/quickstart.md) joins your cluster to a Datum project
  network, step by step.
- [Example workloads](docs/example.md) covers the node requirements, images,
  and the example profiles and pods in [`deploy/`](deploy), for a provider and
  grants you supply.

## Run directly on Linux

Run `task build` and install both binaries from `target/release/`. Run
`connect-cnid` as root under your init system with a dedicated socket
directory, then point your runtime at `connect-cni`. Use the [CNI network
example](docs/configuration.md#cni-network-config) as the plugin configuration.
The daemon must see the same stable sandbox namespace path as the runtime.

## Development and operations

- [Configuration](docs/configuration.md) covers profiles, CNI fields, and error codes.
- [Architecture](docs/architecture.md) covers the source layout, network namespace ownership, and attachment lifecycle.
- [Operations](docs/operations.md) covers credentials, state, diagnostics, upgrades, and removal.
- [Validation](docs/validation.md) covers local checks, the Kubernetes smoke test, and real-provider tests.

## License

Apache-2.0. See `LICENSE`. Third-party notices for the shipped binaries are
in `NOTICE`, which the image carries in `/usr/share/doc/connect-cni/`.
