# Configuration

## Profiles

A profile is a JSON file named `<name>.json` in the profile directory
(`/etc/connect-cni/profiles`). The daemon loads the current profiles when
handling a new ADD or checking readiness. Kubernetes examples are under
[`deploy/profiles`](../deploy/profiles/).

```json
{
  "name": "vpc-a-shared",
  "mode": "node",
  "vpc": "tenant-a/vpc-a",
  "endpoint": {"authority": "masque.example.net", "transport": "auto"},
  "connectors": {"poolDir": "/etc/connect-cni/connectors/${NODE_NAME}/vpc-a-shared"},
  "routes": {"permitted": ["2001:db8:ff::/48"], "excluded": [], "defaultRoute": false},
  "authorization": {"namespaces": ["team-a"], "networks": ["vpc-a-shared"]},
  "localForwarding": "deny",
  "startupTimeoutSeconds": 20,
  "maxMembers": 256
}
```

| Field | Meaning |
| --- | --- |
| `mode` | `attachment` or `node`. |
| `vpc` | `<namespace>/<name>` of the VPC. Every grant in the pool must name it. |
| `endpoint.authority` | The MASQUE authority. Optional `address` (`host:port` to dial instead of resolving the authority), `serverName`, `rootCaFile`, and `transport` (`auto`, `h3`, `h2`). |
| `connectors.poolDir` | The connector pool. `${NODE_NAME}` expands to the daemon's node name. Two profiles may not share a pool. |
| `routes.permitted` | The routes a workload may receive. The installed set is the provider's advertised routes intersected with `permitted`, minus `excluded`. |
| `routes.defaultRoute` | Consent to routes shorter than /16. Without it they are dropped. With it they go in at metric 512, beside the pod's primary default route, never replacing it. |
| `authorization` | The pod namespaces (`"*"` for any) and CNI network names allowed to use the profile. Namespaces come from `K8S_POD_NAMESPACE` in `CNI_ARGS`. |
| `localForwarding` | Shared mode only: `deny` (default) or `allow` traffic between members. |
| `startupTimeoutSeconds` | How long ADD waits for the tunnel to come up. |
| `maxMembers` | Shared mode only: the most members one tunnel takes. |

The profile's revision is a hash of its canonical form. A running attachment
or shared tunnel keeps the revision it started with. A changed profile
applies to new ADDs, which start a new shared tunnel for the new revision
alongside the old one.

Profiles refuse credential fields, and so does the CNI network config.

## CNI network config

```json
{
  "cniVersion": "1.1.0",
  "name": "vpc-a-shared",
  "type": "connect-cni",
  "profile": "vpc-a-shared",
  "socket": "/run/connect-cni/connect-cnid.sock",
  "timeoutSeconds": 30
}
```

`socket` and `timeoutSeconds` are optional. The result lists the interface
in the pod's sandbox, its address and its routes. connect-cni does not
chain onto another plugin's interface. Run it as its own network, as with
Multus.

CNI 1.1 STATUS checks the named profile and returns code 50 when the network
cannot currently admit a new attachment. For node mode, an existing shared
tunnel can admit members while its sole connector is leased, but only while
its client forwards (up, or on the HTTP/2 fallback) on its current
assignment. While it reconnects or restarts, STATUS returns code 50 and ADD
returns code 11 (try again later). CNI 1.1 GC
requires `cni.dev/valid-attachments`. Pass an empty list when the runtime
has no valid attachments for the named network.

Errors use the spec's codes, plus:

| Code | Meaning |
| --- | --- |
| 100 | The profile does not authorize this namespace or network. |
| 101 | No connector is free in the pool, or the shared tunnel is full. |
| 102 | The tunnel did not come up within the startup timeout. |
| 103 | The tunnel failed (for example, the provider refused the grant). |
| 104 | CHECK found the attachment degraded and needing recreation. |

