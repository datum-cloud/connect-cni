# Connect a Kubernetes cluster to a Datum network

This guide gives pods in your own Kubernetes cluster an address on a Datum
project network, so they can reach the workloads, devices and private DNS
names on that network, and be reached from it.

Each pod you choose gets a second interface, `net1`, on the Datum network. Its
normal cluster interface, Services and cluster DNS stay as they are.

```
pod ── net1 ── connect-cnid (one tunnel per node) ══ HTTPS ══ Datum gateway ── your network
 └──── eth0 ── your cluster's own network, unchanged
```

You will create, in this order:

| Where | What | Why |
| --- | --- | --- |
| Each node | A private key | The node's identity. It never leaves the node. |
| Datum project | One `Connector` per node | Registers the node's public key. |
| Datum project | One `ConnectNetworkBinding` per node | Lets that Connector into the network and gives it a /96 of addresses. |
| Cluster | connect-cni and a small signer | Runs the tunnels and signs each node in. |

> [!NOTE]
> connect-cni is a pre-release. There is no published image yet, so you build
> it yourself, and the signer in step 3 is a stand-in for key support that
> connect-cni does not have yet. Try this on a cluster you can afford to
> disrupt first.

## Before you begin

**On your machine**, you need `git`, `jq`, a recent `kubectl` with admin
access to the cluster, Docker or Podman, and
[`datumctl`](https://www.datum.net/docs/quickstart/datumctl/) signed in with
`datumctl login`.

**Your cluster** needs:

- Linux nodes that use containerd, with IPv6 enabled in the kernel and
  `/dev/net/tun` present. The cluster itself can be IPv4-only.
- Permission to run privileged, host-network pods. Fully managed node types
  that forbid them won't work.
- Outbound UDP 443 and TCP 443 from the nodes. The tunnel uses HTTP/3 and
  falls back to HTTP/2 over TCP.
- Node clocks that are kept in sync, for example with NTP. The gateway refuses
  a node whose clock is more than a minute ahead.

**Your Datum project** needs the Connect service and a network. Check both,
and choose a location close to your cluster from the ones that are ready:

```sh
export PROJECT=my-project        # your Datum project
export NETWORK=default           # the network to join
export CLUSTER=my-cluster        # a short name for this cluster, lowercase

datumctl services status connect-datumapis-com --project "$PROJECT"
datumctl get networks --project "$PROJECT"
datumctl get connectgateways --project "$PROJECT"
datumctl get connectgatewayplacements --project "$PROJECT"
```

If Connect isn't active, run
`datumctl services enable connect-datumapis-com --project "$PROJECT"`.

<details>
<summary>If there is no gateway for your network</summary>

Create one. It counts against the project's gateway quota, serves everyone in
the project who joins this network, and can take a few minutes to be ready.

```yaml
# gateway.yaml: apply with
#   datumctl apply --project "$PROJECT" -f gateway.yaml
apiVersion: connect.datumapis.com/v1alpha1
kind: ConnectGateway
metadata:
  name: default              # any name
  namespace: default
spec:
  contractVersion: managed-network-v1
  networkRef: default        # your network
  placement:
    availability:
      minReady: 1
    locationSelector:
      matchExpressions:
        - {key: topology.datum.net/region, operator: Exists}
```

</details>

Set the gateway's name and a location whose placement shows `READY True`:

```sh
export GATEWAY=default
export LOCATION=us-east-1
```

Finally, check that `kubectl` points at the cluster you mean to change. Every
`kubectl` command below uses the current context.

```sh
kubectl config current-context
kubectl get nodes -o wide
```

## 1. Build the image

Work in an empty directory. Later steps refer to the `connect-cni` clone by
relative path.

```sh
git clone https://github.com/datum-cloud/connect-cni
```

Build the image and push it to a registry your nodes can pull from. Build for
your nodes' CPU architecture (add `--platform linux/amd64` or `linux/arm64` if
it differs from your machine's).

```sh
export IMAGE_NAME=registry.example.com/connect-cni IMAGE_TAG=dev
docker build -t "$IMAGE_NAME:$IMAGE_TAG" connect-cni
docker push "$IMAGE_NAME:$IMAGE_TAG"
```

On a [kind](https://kind.sigs.k8s.io/) cluster, set
`IMAGE_NAME=localhost/connect-cni` and replace the push with
`kind load docker-image "$IMAGE_NAME:$IMAGE_TAG" --name <kind-cluster>`.

## 2. Install Multus and choose nodes

[Multus](https://github.com/k8snetworkplumbingwg/multus-cni) lets a pod have
more than one interface. connect-cni needs its "thick" version. Skip this if
your cluster already runs it.

```sh
curl -fsSL https://raw.githubusercontent.com/k8snetworkplumbingwg/multus-cni/v4.3.2/deployments/multus-daemonset-thick.yml |
  sed 's/:snapshot-thick/:v4.3.2-thick/' |
  kubectl apply -f -
kubectl -n kube-system rollout status daemonset/kube-multus-ds --timeout=3m
```

The `sed` pins the image, because the upstream manifest uses a moving tag.

Label the nodes that should reach Datum. Only pods on these nodes can join the
network.

```sh
export NODES="node-1 node-2"
kubectl label node $(echo $NODES) connect-cni.datum.net/enabled=true
```

## 3. Give each node an identity

The Datum gateway lets a node in when it presents a short-lived token signed
with the node's Connector key. This step installs a signer on each labeled
node. It creates the key on first start and rewrites a fresh token every
minute, where connect-cni reads it.

```sh
mkdir -p datum-connect/signer datum-connect/profiles

cat > datum-connect/signer/sign.sh <<'SCRIPT'
#!/bin/bash
# Holds this node's Connector key and keeps a fresh token for every profile.
set -euo pipefail
umask 077
trap 'exit 0' TERM INT
root=/etc/connect-cni
key=$root/keys/node.pem
b64url() { base64 -w0 | tr '+/' '-_' | tr -d '='; }
field() { sed -n "s/.*\"$1\" *: *\"\([^\"]*\)\".*/\1/p" "$2" | head -n1; }

mkdir -p "$root/keys" "$root/connectors/$NODE_NAME"
chmod 0700 "$root/keys" "$root/connectors" "$root/connectors/$NODE_NAME"
if [ ! -s "$key" ]; then
  openssl genpkey -algorithm ed25519 -out "$key.tmp"
  mv "$key.tmp" "$key"
fi
public=$(openssl pkey -in "$key" -pubout -outform DER | tail -c 32 | od -An -v -tx1 | tr -d ' \n')
echo "node=$NODE_NAME publicKey=$public"

unsigned=$(mktemp)
while :; do
  for profile in /profiles/*.json; do
    [ -e "$profile" ] || continue
    vpc=$(field vpc "$profile")
    host=$(field authority "$profile")
    host=${host%%:*}
    pool=$root/connectors/$NODE_NAME/$(basename "$profile" .json)
    now=$(date +%s)
    nonce=$(openssl rand 16 | b64url)
    claims=$(printf '{"key":"%s","vpc":"%s","aud":"%s","iat":%d,"exp":%d,"nonce":"%s"}' \
      "$public" "$vpc" "$host" "$now" "$((now + 300))" "$nonce" | b64url)
    printf 'dck1.%s' "$claims" > "$unsigned"
    signature=$(openssl pkeyutl -sign -rawin -inkey "$key" -in "$unsigned" | b64url)
    mkdir -p "$pool"
    printf '%s\n' "$NODE_NAME" > "$pool/.node"
    printf '{"credential":"dck1.%s.%s","vpc":"%s"}\n' "$claims" "$signature" "$vpc" > "$pool/.connector.tmp"
    mv "$pool/.connector.tmp" "$pool/connector.json"
  done
  sleep 60 &
  wait $!
done
SCRIPT

cat > datum-connect/signer/signer.yaml <<'YAML'
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: connect-cni-signer
  namespace: connect-cni
spec:
  selector:
    matchLabels: {app.kubernetes.io/name: connect-cni-signer}
  template:
    metadata:
      labels: {app.kubernetes.io/name: connect-cni-signer}
    spec:
      automountServiceAccountToken: false
      priorityClassName: system-node-critical
      nodeSelector:
        connect-cni.datum.net/enabled: "true"
      tolerations:
        - operator: Exists
      containers:
        - name: signer
          image: ghcr.io/datum-cloud/connect-cni
          command: ["/bin/bash", "/scripts/sign.sh"]
          env:
            - name: NODE_NAME
              valueFrom: {fieldRef: {fieldPath: spec.nodeName}}
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities: {drop: ["ALL"]}
          resources:
            requests: {cpu: 5m, memory: 16Mi}
            limits: {memory: 64Mi}
          volumeMounts:
            - {name: connect-cni, mountPath: /etc/connect-cni}
            - {name: profiles, mountPath: /profiles, readOnly: true}
            - {name: scripts, mountPath: /scripts, readOnly: true}
            - {name: tmp, mountPath: /tmp}
      volumes:
        - name: connect-cni
          hostPath: {path: /etc/connect-cni, type: DirectoryOrCreate}
        - name: profiles
          configMap: {name: connect-cni-profiles, optional: true}
        - name: scripts
          configMap: {name: connect-cni-signer-script}
        - name: tmp
          emptyDir: {medium: Memory}
YAML

cat > datum-connect/signer/kustomization.yaml <<YAML
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources: [signer.yaml]
configMapGenerator:
  - name: connect-cni-signer-script
    namespace: connect-cni
    files: [sign.sh]
images:
  - {name: ghcr.io/datum-cloud/connect-cni, newName: $IMAGE_NAME, newTag: "$IMAGE_TAG"}
YAML

kubectl apply -f connect-cni/deploy/namespace.yaml
kubectl apply -k datum-connect/signer
kubectl -n connect-cni rollout status daemonset/connect-cni-signer --timeout=3m
```

Each node prints its public key. The private key stays on the node, in
`/etc/connect-cni/keys/node.pem`, readable by root only.

```sh
kubectl -n connect-cni logs -l app.kubernetes.io/name=connect-cni-signer --tail=-1 |
  grep '^node=' | sort -u | tee datum-connect/nodes.txt
```

```
node=node-1 publicKey=4c71…7ed1
node=node-2 publicKey=2fff…5acf
```

You should see one line for every node you labeled.

## 4. Register the nodes with Datum

This creates a Connector and a network binding for each node in `nodes.txt`:

```sh
while read -r node key; do
  name=$CLUSTER-${node#node=}
  cat <<YAML
---
apiVersion: connect.datumapis.com/v1alpha1
kind: Connector
metadata: {name: $name, namespace: default}
spec:
  classRef: connect-masque-v1
  publicKey: ${key#publicKey=}
---
apiVersion: connect.datumapis.com/v1alpha1
kind: ConnectNetworkBinding
metadata: {name: $name-$NETWORK, namespace: default}
spec:
  connectorRef: $name
  gatewayRef: $GATEWAY
  networkRef: $NETWORK
  preferredLocation: $LOCATION
YAML
done < datum-connect/nodes.txt > datum-connect/connectors.yaml

datumctl apply --project "$PROJECT" -f datum-connect/connectors.yaml
```

Within a minute or so, the gateway accepts the keys. Run this until every line
says `True Authorized`, with the same location on each:

```sh
datumctl get connectnetworkbindings --project "$PROJECT" -n default -o json |
  jq -r --arg c "$CLUSTER-" '.items[] | select(.metadata.name | startswith($c))
    | [.metadata.name, (.status.conditions[]? | select(.type == "Ready") | .status, .reason),
       .status.location, .status.networkPlan.expectedPrefix] | join(" ")'
```

```
my-cluster-node-1-default True Authorized us-east-1 fd20:1:2::6:0:0/96
my-cluster-node-2-default True Authorized us-east-1 fd20:1:2::4:0:0/96
```

The last column is the range that node's pods get their addresses from.

## 5. Install connect-cni

A *profile* tells connect-cni which gateway to use, which destinations go
through the tunnel, and which namespaces may use it. The binding has all the
connection details, so generate the profile from it. All your nodes share the
profile, which is why they must share a location.

`APP_NAMESPACE` is the namespace whose pods may join the network:

```sh
export APP_NAMESPACE=datum-demo
binding=$(sed -n 's/^node=\([^ ]*\).*/\1/p' datum-connect/nodes.txt | head -n1)
binding=$CLUSTER-$binding-$NETWORK

datumctl get connectnetworkbinding "$binding" --project "$PROJECT" -n default -o json |
  jq -e --arg name "datum-$NETWORK" --arg ns "$APP_NAMESPACE" '.status | {
    name: $name,
    mode: "node",
    vpc: .transport.vpcSelector,
    endpoint: {authority: .transport.authority, transport: "auto"},
    connectors: {poolDir: "/etc/connect-cni/connectors/${NODE_NAME}/\($name)"},
    routes: {permitted: .networkPlan.destinationPrefixes, defaultRoute: false},
    authorization: {namespaces: [$ns], networks: [$name]},
    localForwarding: "allow"
  }' > "datum-connect/profiles/datum-$NETWORK.json"
cat "datum-connect/profiles/datum-$NETWORK.json"
```

Check that `routes.permitted` doesn't overlap your cluster's pod, Service or
node ranges. If you want pods on the same node kept apart from each other on
the Datum network, change `localForwarding` to `deny`.

Install everything:

```sh
cat > datum-connect/kustomization.yaml <<YAML
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../connect-cni/deploy
  - signer
configMapGenerator:
  - name: connect-cni-profiles
    namespace: connect-cni
    behavior: replace
    files:
      - profiles/datum-$NETWORK.json
images:
  - {name: ghcr.io/datum-cloud/connect-cni, newName: $IMAGE_NAME, newTag: "$IMAGE_TAG"}
YAML

kubectl apply -k datum-connect
kubectl -n connect-cni rollout restart daemonset/connect-cni-signer
kubectl -n connect-cni rollout status daemonset/connect-cni-signer --timeout=3m
kubectl -n connect-cni rollout status daemonset/connect-cnid --timeout=3m
```

The restart makes the signer pick up the new profile at once.

## 6. Connect a pod

A `NetworkAttachmentDefinition` makes the network available in a namespace. A
pod joins it with one annotation.

```sh
cat > datum-connect/demo.yaml <<YAML
apiVersion: v1
kind: Namespace
metadata: {name: $APP_NAMESPACE}
---
apiVersion: k8s.cni.cncf.io/v1
kind: NetworkAttachmentDefinition
metadata: {name: datum-$NETWORK, namespace: $APP_NAMESPACE}
spec:
  config: |
    {"cniVersion": "1.1.0", "name": "datum-$NETWORK", "type": "connect-cni", "profile": "datum-$NETWORK"}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: demo, namespace: $APP_NAMESPACE}
spec:
  replicas: 3
  selector: {matchLabels: {app: demo}}
  template:
    metadata:
      labels: {app: demo}
      annotations:
        k8s.v1.cni.cncf.io/networks: datum-$NETWORK      # joins the network
    spec:
      nodeSelector:
        connect-cni.datum.net/enabled: "true"            # runs on a connected node
      containers:
        - name: app
          image: busybox:1.37.0
          command: ["sh", "-c", "mkdir /www; hostname > /www/index.html; exec httpd -f -p 8080 -h /www"]
YAML

kubectl apply -f datum-connect/demo.yaml
kubectl -n "$APP_NAMESPACE" rollout status deployment/demo --timeout=3m
```

To connect your own workloads, add that annotation and `nodeSelector` to their
pod templates.

## 7. Check the connection

List each pod's Datum address:

```sh
kubectl -n "$APP_NAMESPACE" get pods -l app=demo -o json | jq -r '.items[]
  | [.metadata.name, .spec.nodeName,
     (.metadata.annotations["k8s.v1.cni.cncf.io/network-status"] | fromjson[] | select(.interface == "net1").ips[0])]
  | join("  ")'
```

Then reach something on the network. For a Datum workload, take its address
from the `NETWORK IP` column of
`datumctl get instances --project "$PROJECT" -o wide` (without the `/96`):

```sh
export TARGET=fd20:1:2::3:0:0
kubectl -n "$APP_NAMESPACE" exec deploy/demo -- ping -6 -c 3 "$TARGET"
```

It works in the other direction too. From a Datum workload, or a computer that
ran `datumctl connect join`, use a pod's address from the list above. The `-g`
lets curl accept the brackets, and the demo listens on port 8080:

```sh
curl -g "http://[POD_ADDRESS]:8080/"
```

It prints the pod's name.

Private names under `datum.internal` resolve through the network's resolver.
Its address is the `/128` in the profile's `routes.permitted`, `fd53::53`
here. Cluster DNS doesn't know about it, so ask it directly, or forward
`datum.internal` to it from a resolver that runs in a connected pod:

```sh
kubectl -n "$APP_NAMESPACE" exec deploy/demo -- \
  nslookup -type=aaaa INSTANCE.instances.datum.internal fd53::53
```

### What Datum shows for your cluster

Datum knows your nodes, not your pods. Each node appears as a Connector with a
binding, and connect-cni hands out addresses from the node's /96 inside the
cluster. So connected pods:

- **aren't listed** by `datumctl network describe` or
  `datumctl network interface list`, which show Datum's own instances. Use the
  pod list at the start of this step instead.
- **have no `datum.internal` names.** Those exist for Datum instances. Neither
  pods nor Connectors get one, so a name like
  `my-cluster-node-1.datum.internal` doesn't resolve.

Reach pods by address. An address can change when its pod is recreated, so
update any DNS record or hosts entry that you point at one.

## Limit who can connect

- **In the cluster**, only namespaces in the profile's
  `authorization.namespaces` can join.
- **From the Datum side**, anything on the network can open connections to
  your pods' Datum addresses. Kubernetes NetworkPolicy generally doesn't apply
  to `net1`, so have your apps listen only where they should, or authenticate
  callers.
- **On the nodes**, root can read the node's key. Anyone who can run
  privileged pods on a node can act as that node on your Datum network.

## Everyday changes

**Add a node.** New nodes, including ones an autoscaler adds, are not connected
until you register them. Label the node, then repeat the last command of step 3 and all of
step 4. Existing nodes are left as they are. Do the same if you rebuild a node
under its old name, since it will have a new key.

**Change the profile**, for example to allow another namespace. Running pods
keep the settings they started with and hold their node's only connector, so a
rolling restart gets stuck with `no free connector`. Stop the connected pods
first:

```sh
kubectl -n "$APP_NAMESPACE" scale deployment/demo --replicas=0
kubectl -n "$APP_NAMESPACE" wait --for=delete pod -l app=demo --timeout=2m
# edit datum-connect/profiles/*.json, then:
kubectl apply -k datum-connect
kubectl -n connect-cni rollout restart daemonset/connect-cni-signer daemonset/connect-cnid
kubectl -n connect-cni rollout status daemonset/connect-cnid --timeout=3m
kubectl -n "$APP_NAMESPACE" scale deployment/demo --replicas=3
```

**Join another network.** Repeat steps 4 to 6 with a different `NETWORK`, and
keep the earlier profile in `profiles/` and in the `files` list. Nodes keep
their keys and Connectors. Use only one profile per network, because a node can
hold one session on it at a time.

**Upgrade connect-cni.** Build and push a new tag, set it in both
`kustomization.yaml` files, and run `kubectl apply -k datum-connect`. Pods keep
running and keep their addresses. Their Datum traffic pauses for a few seconds
as each node's daemon is replaced.

**Cut off one node.** Delete its binding. Its tunnel closes within about half a
minute, and it can't reconnect:

```sh
datumctl delete connectnetworkbinding "$CLUSTER-<node>-$NETWORK" --project "$PROJECT" -n default
```

To let it back in, repeat step 4, then recreate the pods on that node.

## Troubleshooting

Start with the pod's events, then the daemon's view of its tunnels:

```sh
kubectl -n "$APP_NAMESPACE" get events --sort-by=.lastTimestamp
kubectl -n connect-cni exec daemonset/connect-cnid -c connect-cnid -- connect-cni inspect
kubectl -n connect-cni logs -l app.kubernetes.io/name=connect-cnid -c connect-cnid --tail=50
```

`exec daemonset/…` picks one node. Use a pod name to choose another. A healthy
tunnel shows `"sdkState": "up"`, or `"fallback"` when it is using TCP. That is
normal for a minute or so after a reconnect. If it stays that way, something is
probably blocking UDP 443.

| What you see | What to do |
| --- | --- |
| Pod stuck in `ContainerCreating`: `holds no connector grants` | The signer hasn't written a token on that node yet. Kubernetes retries by itself. If it persists, check that the signer pod is running there. |
| `no free connector … 1 connectors, all leased` | Pods with an older profile are still on the node. See **Change the profile**. |
| `namespace "…" may not use profile` | Add the namespace to `authorization.namespaces` in the profile. |
| `no profile "…" on this node` | The daemon hasn't seen a new profile yet. It can take a minute, or restart `daemonset/connect-cnid`. |
| `refused the credential … 401, expired`, or `"sdkState": "revoked"` | The gateway doesn't accept the node's key. It says `expired` whatever the cause. Check that the node's binding is `True Authorized`, that its Connector's `publicKey` matches the signer's log, and that the node's clock is right. Then recreate the node's connected pods, because a refused tunnel doesn't retry. |
| `refused the request … 503` | Usually the node's previous session is still closing, for example just after you recreated its pods. It clears by itself within about 15 seconds. |
| `refused the credential … 403` | The profile's `vpc` doesn't match the binding. Repeat step 5. |
| It worked, then every node failed | Compare the bindings' location in step 4 with the one you chose. If Datum now serves them from another location, repeat step 5, following **Change the profile**. |
| Binding never becomes `True Authorized` | `datumctl describe connectnetworkbinding NAME --project "$PROJECT"` shows the reason. Check that the location's gateway placement is ready. |
| Pod has no `net1` and no error | The pod's annotation is missing or misspelled, or Multus isn't running on the node. |
| `Could not resolve host` for a pod or node name under `datum.internal` | Pods and Connectors have no names there. See [What Datum shows for your cluster](#what-datum-shows-for-your-cluster). |
| Ping between two pods on one node fails, but works across nodes | `localForwarding` is `deny`. |

## Remove everything

Remove the connected pods first, so their addresses are released cleanly:

```sh
kubectl delete -f datum-connect/demo.yaml
kubectl delete -k datum-connect
kubectl label node $(echo $NODES) connect-cni.datum.net/enabled-
datumctl delete --project "$PROJECT" -f datum-connect/connectors.yaml
```

Then, as root on each node, delete the key and the leftover files:

```sh
rm -rf /etc/connect-cni /var/lib/connect-cni /run/connect-cni /opt/cni/bin/connect-cni
```

If that reports `Device or resource busy`, unmount what is left under
`/var/lib/connect-cni/netns/` and run it again.

Leave Multus in place if anything else uses it. The network and its gateway
stay in your project.

## Learn more

- [Example workloads](example.md) runs the repository's shared and dedicated
  example profiles, with a provider and grants you supply.
- [Configuration](configuration.md) lists every profile field and error code,
  and `mode: attachment`, which gives each pod its own tunnel.
- [Operations](operations.md) covers node state, upgrades and recovery.
- [Architecture](architecture.md) explains how attachments work and why the
  daemon is privileged.
