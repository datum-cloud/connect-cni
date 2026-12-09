# Operating connect-cni

## Credential provisioning

Each connector is one file, `<poolDir>/<connector>.json`, holding the grant
the SDK reads: `{"credential": "...", "vpc": "<namespace>/<name>"}`. The
daemon hands the file to the SDK and checks only the `vpc` field; it never
copies the credential into the journal, CNI results, logs, command lines or
`inspect` output.

Provision grants per node, so that each node holds only its own:

```
/etc/connect-cni/connectors/
  node-a/
    vpc-a-shared/
      .node          # contains "node-a"
      sa0.json
    vpc-a-dedicated/
      da0.json
      da1.json
```

A grant is a credential. Make the connectors tree root-only: directories
0700 and grant files 0600, owned by root.

```sh
install -d -m 0700 -o root -g root /etc/connect-cni/connectors
install -m 0600 -o root -g root sa0.json /etc/connect-cni/connectors/node-a/vpc-a-shared/
```

The DaemonSet creates `/etc/connect-cni/connectors` as 0755 when it is
missing, so create it yourself first or tighten it afterwards. The daemon
logs a warning for each grant file that group or others can access. If
grants come from a Secret, set the volume's `defaultMode` to `0400`.

A `.node` file fences a pool to one node: a daemon on any other node refuses
to lease from it. Use it whenever a pool directory could be visible on more
than one node, for example when grants come from a shared Secret.

Dedicated profiles need one connector per concurrent attachment on the
node. Shared profiles need one per node, plus one per profile revision while
an old revision still has members.

Leases live in the state directory (`leases/<profile>/<connector>`) and are
created exclusively, so two attachments never share a connector.

## Persistent state

| Path | Contents |
| --- | --- |
| `/var/lib/connect-cni/attachments/` | One journal record per attachment. |
| `/var/lib/connect-cni/tunnels/` | One record per shared tunnel. |
| `/var/lib/connect-cni/leases/` | Connector leases. |
| `/var/lib/connect-cni/netns/` | Bind mounts of shared routing namespaces. |
| `/var/lib/connect-cni/daemon.lock` | Lock held by the daemon that owns the directory. |
| `/run/connect-cni/` | The socket. |

Records are written atomically and hold no credentials. The state
directory must persist across daemon restarts, and on Kubernetes it needs
`mountPropagation: Bidirectional` so routing namespaces stay mounted on the
host.

One daemon owns a state directory at a time. On start the daemon takes an
exclusive lock on `daemon.lock` before it recovers or binds the socket; a
second daemon given the same directory exits with an error and leaves the
running daemon and its socket alone. The kernel releases the lock when the
owner exits or crashes, so a replacement can start right after.

The runtime's sandbox mounts must also be visible to the daemon. Use the
[Kubernetes mount layout](architecture.md#namespace-mounts-and-privileges)
when starting the daemon in a container.

## Upgrade

Roll the DaemonSet. On SIGTERM the daemon stops its SDK clients and exits.
Pod interfaces, TUN devices (persistent), routing namespaces and the
journal stay. The new daemon recovers before it accepts requests: it
restarts tunnels for committed attachments and reattaches their TUNs, so
pods keep their addresses. Traffic pauses for the restart.

## Removal

1. Delete the pods that use connect-cni networks, so their DELs run.
2. `kubectl delete -k deploy`.
3. On each node, remove `/opt/cni/bin/connect-cni`, then
   `/var/lib/connect-cni` once no routing namespace is mounted under its
   `netns/` directory (`umount` any that are).

## Diagnostics

```
connect-cni inspect [--socket PATH]
```

prints the daemon's view as JSON: each attachment with its mode, connector,
address, routes, SDK state (`up`, `fallback`, `down`, `revoked`,
`incompatible`) and statistics, and each shared tunnel with its members,
prefix and withdrawn members. On Kubernetes, run it in the daemon pod:
`kubectl -n connect-cni exec ds/connect-cnid -- connect-cni inspect`.
Credentials never appear in it. If an attachment or tunnel record in the
journal can't be read, `inspect` fails with an error naming that journal
instead of printing a partial or empty inventory.

Use `connect-cni ping` to check connectivity to the daemon socket and
`connect-cni ready` to check node-wide readiness. A ready daemon has
completed startup recovery, can write its state, and has at least one
valid profile. Per-network capacity is reported by CNI STATUS.

The daemon logs with `tracing`; set `RUST_LOG` (for example
`RUST_LOG=connect_cni=debug`).

`connect-cni version` prints the plugin, SDK and contract versions.

## Recovery and operations

**Daemon restart or crash.** On start the daemon reverses any ADD or DEL
it was in the middle of, restarts tunnels for committed attachments,
releases leases no record owns, and removes routing namespaces no tunnel
owns. An ADD that was in flight fails to its caller, which retries.
Startup fails if the attachment or tunnel inventory cannot be read.
Restore access to the state directory or repair the journal before
restarting the daemon.

**Reconnects.** The SDK reconnects on its own. HTTP/2 fallback is healthy.
Neither changes the attachment.

**New routes.** When the provider advertises a permitted route a shared
tunnel doesn't carry yet, including one it withdrew earlier, the daemon
installs it toward the tunnel. Members that join later list it in their
results; existing members keep the results they were given. A route that
fails to install is retried on the next reconcile.

**Changed assignment.** When the provider moves the prefix, changes the
client address or withdraws a route the attachment's result lists, the
daemon removes the affected routes and marks the attachment
`needsRecreate`. CHECK then fails with code 104, and the runtime or an
operator recreates the pod. Shared members whose address falls outside a
new prefix are marked the same way; new members use the new prefix. The
daemon brings such a member's veth down before it removes the member's
rules, and leaves members the new prefix still carries alone. If removal
fails, the member stays pending, CHECK fails with code 104, and the next
reconcile retries it.

**Revoked or incompatible.** Terminal. The attachment, or every member of a
shared tunnel, is marked for recreation, and a failed shared tunnel takes no
new member. Replace the grant, then recreate the pods.

**Connector reclaim after node loss.** Leases are node-local, so a lost
node's connectors are free as soon as another node's daemon can see the
grant files. Before moving a lost node's grants to another node, make sure
the lost node will not come back with them: the provider allows one session
per connector. Move or rewrite the `.node` fence with the grants.

**Pod deleted without DEL.** The daemon checks every committed
attachment's namespace each reconcile interval (`--reconcile-seconds`) and
at start. When the namespace path no longer exists, or holds another
namespace, it deletes the attachment: it releases the connector or leaves
the shared tunnel, and the last member stops the tunnel. A namespace it
can't check for any other reason is left alone. A later DEL finds nothing
and succeeds. The runtime's CNI GC (spec 1.1) also removes attachments not
in `cni.dev/valid-attachments`, scoped to the network.

