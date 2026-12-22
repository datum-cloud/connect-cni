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
> build one locally (see [Build and load a local image](#build-and-load-a-local-image)).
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

Use Linux nodes with IPv6, TUN, and thick Multus. The base manifests target
containerd with sandbox namespace mounts under `/run/netns` (including
`/var/run/netns` through the usual symlink). The directory must already
exist on each enabled node. The DaemonSet mounts it read-only with
`HostToContainer` propagation so recovery and periodic cleanup see sandbox
mount changes. If your runtime uses another directory, use an overlay that
changes both the `sandbox-netns` host path and container mount to match the
path in `CNI_NETNS`.

The Multus daemon must be able to run the plugin from the node's CNI binary
directory and reach the node's `/run/connect-cni/connect-cnid.sock`. The
standard thick Multus host-root chroot provides this access. The DaemonSet
uses privileged execution and host networking. See the
[architecture guide](docs/architecture.md) for the privileges and mounts.

### Build and load a local image

Build and load the image with Docker, kind, and the Kustomize CLI.

```sh
docker build -t connect-cni:dev .
kind load docker-image connect-cni:dev --name <kind-cluster>
(cd deploy && kustomize edit set image ghcr.io/datum-cloud/connect-cni=connect-cni:dev)
```

This edits the image reference in your checkout. For another cluster, put
the image in a registry the nodes can reach and set the image to that
reference instead.

For a published release, keep the tag in
[the Kustomization](deploy/kustomization.yaml) or set the image to
a verified digest. The [release workflow](.github/workflows/release.yaml)
publishes Linux amd64 and arm64 images to GHCR from a version tag on `main`
that matches `Cargo.toml`, with a build provenance attestation:

```sh
gh attestation verify oci://ghcr.io/datum-cloud/connect-cni:<tag> --repo datum-cloud/connect-cni
```

The Kustomization pins the next release, `v0.1.0`, which does not exist
until it is tagged; `kubectl apply -k deploy` fails to pull the image until
then.

### Configure and attach workloads

1. [Provision per-node grants](docs/operations.md#credential-provisioning).
   For the example workloads, provision one connector for each of the shared
   and dedicated profiles.
2. Edit the [profile JSON files](deploy/profiles/) for your VPC,
   provider, and routes. Kustomize generates the profile ConfigMap directly
   from these files. If the provider needs a private CA, mount the public CA
   certificate read-only into the daemon and set `endpoint.rootCaFile` to
   its path inside the daemon container.
3. Label the nodes where the daemon and example workloads should run, then
   apply the manifests. With more than one eligible node, place both shared
   example pods on the same node to observe one shared tunnel.

```sh
kubectl label node <node> connect-cni.datum.net/enabled=true
kubectl apply -k deploy
kubectl -n connect-cni rollout status daemonset/connect-cnid
kubectl apply -f deploy/examples/multus.yaml
```

The example includes the `team-a` namespace, two NetworkAttachmentDefinitions,
and three workloads constrained to enabled nodes. The init container installs
`connect-cni` in `/opt/cni/bin`. The daemon's pod is ready when recovery has
finished, its state directory is writable, and it has a valid profile.
Use CNI STATUS for capacity on a particular network and CHECK for an
individual attachment.

### Run directly on Linux

Run `task build` and install both binaries from `target/release/`. Run
`connect-cnid` as root under your init system with a dedicated socket
directory, then point your runtime at `connect-cni`. Use the [CNI network
example](docs/configuration.md#cni-network-config) as the plugin configuration.
The daemon must see the same stable sandbox namespace path as the runtime.

## Development and operations

- [Connect a Kubernetes cluster](docs/connect-a-cluster.md) is a step-by-step guide to joining a cluster to a Datum project network.
- [Configuration](docs/configuration.md) covers profiles, CNI fields, and error codes.
- [Architecture](docs/architecture.md) covers the source layout, network namespace ownership, and attachment lifecycle.
- [Operations](docs/operations.md) covers credentials, state, diagnostics, upgrades, and removal.
- [Validation](docs/validation.md) covers local checks, the Kubernetes smoke test, and real-provider tests.

## License

Apache-2.0. See `LICENSE`. Third-party notices for the shipped binaries are
in `NOTICE`, which the image carries in `/usr/share/doc/connect-cni/`.
