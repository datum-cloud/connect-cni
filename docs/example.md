# Run the example workloads

This installs connect-cni from the manifests in [`deploy/`](../deploy) with
their example profiles, one shared and one dedicated, and runs three example
pods. You supply the provider and its connector grants. To join a cluster to a
Datum project network instead, follow the [quickstart](quickstart.md).

Run the commands from the root of this repository.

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
[architecture guide](architecture.md) for the privileges and mounts.

## Build and load a local image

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
[the Kustomization](../deploy/kustomization.yaml) or set the image to
a verified digest. The [release workflow](../.github/workflows/release.yaml)
publishes Linux amd64 and arm64 images to GHCR from a version tag on `main`
that matches `Cargo.toml`, with a build provenance attestation:

```sh
gh attestation verify oci://ghcr.io/datum-cloud/connect-cni:<tag> --repo datum-cloud/connect-cni
```

The Kustomization pins the next release, `v0.1.0`, which does not exist
until it is tagged; `kubectl apply -k deploy` fails to pull the image until
then.

## Configure and attach workloads

1. [Provision per-node grants](operations.md#credential-provisioning).
   For the example workloads, provision one connector for each of the shared
   and dedicated profiles.
2. Edit the [profile JSON files](../deploy/profiles/) for your VPC,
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
