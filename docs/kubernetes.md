# Strict Kubernetes clusters

What Aegis needs from a cluster that enforces the "restricted" Pod Security Standard, what a first install needs, and what to check before an upgrade. The rest of the Kubernetes guide is in [Operations and deployment](operations.md#kubernetes-deployment).

## Pod security

With default settings, every pod of the Helm chart and of `deploy/k8s/base` passes the "restricted" standard, so you can enforce it on the namespace:

```bash
kubectl label namespace aegis pod-security.kubernetes.io/enforce=restricted
```

All pods run as uid and gid 10001. No container runs as root or adds a capability, unless you turn on [the ownership switch](#volume-ownership).

OpenShift has its own rules on top. Its default `restricted-v2` constraint refuses a fixed uid such as 10001, so bind the ServiceAccount the pods use to `nonroot-v2`. We have not tested Aegis on OpenShift.

## First install with Helm

One Secret is enough:

```bash
kubectl create namespace aegis
kubectl -n aegis create secret generic aegis-secrets \
  --from-literal=AEGIS_API_KEY="$(openssl rand -hex 32)"
helm install aegis deploy/helm/aegis --namespace aegis
kubectl -n aegis rollout status deployment/aegis
```

Use `kubectl rollout status` instead of `helm install --wait`. Many storage classes create a volume only when a pod first uses it, so the backup claim stays `Pending` until the first nightly backup, and `--wait` runs into its timeout although Aegis is up.

## The key for watched services

`AEGIS_SERVICE_KEY` is what Aegis sends to the admin API of a service it may fix. The Helm chart needs the Secret that holds it (`secrets.existingServiceSecret`, by default `aegis-service-secrets`) only when `catalog.content` gives a service an `admin_url`:

| Catalog | Secret missing |
| --- | --- |
| No `admin_url`, or the bundled demo catalog | Aegis starts without it |
| At least one `admin_url` | The pod waits in `CreateContainerConfigError`; `kubectl describe pod` names the missing Secret, and the notes `helm install` prints show how to create it |

```bash
kubectl -n aegis create secret generic aegis-service-secrets \
  --from-literal=AEGIS_SERVICE_KEY="$(openssl rand -hex 32)"
```

Give the service the same key, and never `AEGIS_API_KEY`. A pod that is waiting for the Secret starts by itself. A running pod reads Secrets only when it starts, so after creating or changing one run `kubectl -n aegis rollout restart deployment/aegis`.

If the Secret exists but has no `AEGIS_SERVICE_KEY`, Aegis starts, watches your services, and logs a warning that names the ones it cannot fix.

`deploy/k8s/base` always needs both Secrets, because the demo services it includes use the service key.

## Volume ownership

The data and backup volumes are made writable through the pod's `fsGroup`: Kubernetes gives the volume to group 10001 when it mounts it. This works with block storage from the common cloud providers.

Some storage ignores `fsGroup`: NFS, `hostPath`, and CSI drivers with `fsGroupPolicy: None`. That is fine if the volume is writable by uid 10001 anyway. If only root can write to it, Aegis stops, and `kubectl describe pod` shows why:

```text
Refusing to start: /data is not writable by uid 10001 (owner 0:0, mode 0755). On Kubernetes, storage
that ignores the pod's fsGroup needs persistence.fixOwnership=true in the Helm chart, or the
deploy/k8s/fix-ownership component with Kustomize (docs/kubernetes.md). ...
```

The backup job reports the same for `/backups` in its log. There are two ways out:

- Make uid 10001 the owner of the volume on the storage side. The pods stay "restricted".
- Turn on the ownership switch. Before Aegis or a backup starts, a container then changes the owner of the volume. It runs as root with the `CHOWN` capability, so a namespace that enforces "restricted" refuses these pods.

With Helm:

```bash
helm upgrade aegis deploy/helm/aegis --namespace aegis --reuse-values \
  --set persistence.fixOwnership=true
```

With Kustomize, add the component to the overlay you apply, for example `deploy/k8s/overlays/production`:

```yaml
components:
  - ../../fix-ownership
```

The new owner stays on the volume. Once Aegis has started and one backup has succeeded, you can turn the switch off again and enforce "restricted".

## Upgrading an existing installation

Earlier releases always ran the ownership container, on every start of Aegis and before every backup. The volumes those pods have used therefore already belong to uid 10001, and most installations upgrade without any change.

You need the switch only if your storage ignores `fsGroup`, hands over volumes that only root can write, **and** one of these is true:

- No backup has run yet, so the backup volume still belongs to root. This prints the last successful backup:

  ```bash
  kubectl -n aegis get cronjob -o custom-columns=NAME:.metadata.name,LAST_SUCCESS:.status.lastSuccessfulTime
  ```

- The data or backup volume is new, for example after moving to another storage class.
- Something running as root, such as a manual restore, wrote to the volume after Aegis or the backup last started.

If you are not sure, upgrade without the switch. Aegis checks the volume before it opens the database, so a wrong guess changes no data: the pod stops with the message above, and you turn the switch on.

Upgrade first and label the namespace afterwards. The pods of earlier releases are refused in a namespace that enforces "restricted".

## Restoring a backup in a restricted namespace

The helper pod in [Operations and deployment](operations.md) needs two additions before a namespace that enforces "restricted" accepts it. Add `seccompProfile: {type: RuntimeDefault}` to the pod's `securityContext`, and this to its container:

```yaml
securityContext:
  allowPrivilegeEscalation: false
  capabilities: {drop: [ALL]}
```

## Outgoing connections

The optional network policy limits incoming connections. It can also limit what Aegis connects to. This is off by default, needs a network plugin that enforces NetworkPolicy, and keeps DNS on port 53 open for you.

With Helm, list the destinations. Everything you leave out is cut off:

```yaml
networkPolicy:
  enabled: true
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: monitoring
      ports:
        - {protocol: TCP, port: 9090}   # Prometheus
        - {protocol: TCP, port: 3100}   # Loki
```

With Kustomize, edit `deploy/k8s/networkpolicy/egress/egress.yaml`, then run `kubectl apply -k deploy/k8s/networkpolicy/egress`. It allows DNS, the demo services, and Prometheus and Loki in the `monitoring` namespace.

Allow everything you use:

- Prometheus and Loki, and Datadog or CloudWatch
- each service's `admin_url`
- notification receivers and the mail server
- the AI provider and the single sign-on issuer
- PostgreSQL
- the Kubernetes API server, if Aegis may fix Deployments

Two details to watch:

- Use the port the destination pod listens on, not the port of its Service.
- If your DNS pods listen on another port (OpenShift uses 5353), add a rule for it.

The policy covers the Aegis pod only, not the backup job.
