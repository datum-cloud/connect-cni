# Architecture

connect-cni ships two Linux binaries in one Rust package. The runtime invokes
the short-lived plugin. The node daemon owns the persistent journal, connector
leases, SDK clients, and networking resources.

| Path | Responsibility |
| --- | --- |
| [`src/bin/`](../src/bin) | Plugin and daemon entry points. |
| [`src/plugin.rs`](../src/plugin.rs), [`src/cni.rs`](../src/cni.rs), [`src/ipc.rs`](../src/ipc.rs) | CNI protocol, Unix socket requests, and namespace descriptor transfer. |
| [`src/daemon/`](../src/daemon) | Attachment lifecycle, shared tunnel membership, recovery, and reconciliation. |
| [`src/profile.rs`](../src/profile.rs), [`src/pool.rs`](../src/pool.rs), [`src/journal.rs`](../src/journal.rs) | Profile authorization and revisions, connector leases, and persistent attachment and tunnel records. |
| [`src/netns.rs`](../src/netns.rs), [`src/netlink.rs`](../src/netlink.rs), [`src/routes.rs`](../src/routes.rs), [`src/tun.rs`](../src/tun.rs), [`src/tunnel.rs`](../src/tunnel.rs) | Namespace operations, kernel programming, route policy, and the interface to the Datum Connect SDK. |
| [`deploy/`](../deploy), [`tests/`](../tests) | Kubernetes manifests, plus CNI, kernel, provider, and lifecycle validation. |

## Attachment lifecycle

1. The plugin opens the sandbox namespace and passes the descriptor over the
   root-accessible Unix socket. ADD checks that the daemon can also reopen
   the runtime path and match the namespace's device, inode, and cookie.
2. The daemon serializes requests by network, container ID, and interface
   name. It authorizes new attachments against the selected profile and
   records intent before allocating resources. A retried ADD for the same
   sandbox returns the committed result.
3. Dedicated mode leases a connector and installs a persistent TUN in the
   sandbox. Shared mode leases one connector per profile revision and
   forwards through its own routing namespace. Each member gets a veth and
   one /128 from the assigned prefix. The last member's DEL stops the tunnel.
4. CHECK verifies the committed result and the kernel state. Incompatible
   assignment changes remove affected routes and mark the attachment for
   recreation. DEL releases owned resources. Recovery uses the journal to
   reconcile interrupted operations before serving requests.

ADD records each sandbox interface before it creates it, under a name that
only that attachment uses. The dedicated TUN is created under a staging name
derived from the attachment key, and its index is recorded before it is
renamed to the requested interface name. The shared veth is recorded by its
routing-namespace end, which is also derived from the key. Recovery after an
interruption at any point therefore removes the interface that ADD created,
and leaves an interface that was already in the sandbox under the requested
name.

## Namespace mounts and privileges

The daemon needs `CAP_NET_ADMIN` for network programming, `CAP_SYS_ADMIN`
to enter and bind-mount namespaces, and access to `/dev/net/tun`. It runs
in the host network namespace. Namespace operations use short-lived worker
threads so SDK sockets stay in the host network namespace.

The DaemonSet runs the daemon `privileged` rather than granting just those
capabilities. Its state directory is mounted with `Bidirectional`
propagation, so the routing namespaces it bind-mounts there stay visible to
the host and outlive a daemon restart, and Kubernetes accepts
`Bidirectional` only for privileged containers.

The Kubernetes DaemonSet mounts the runtime's namespaces at `/run/netns`
with host-to-container propagation. It separately mounts the daemon's own
state directory with bidirectional propagation so shared routing namespaces
survive daemon pod replacement. Host PID visibility is unnecessary for
the supported runtime mount layout.
