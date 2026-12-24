# Strict Kubernetes clusters

What Aegis needs from a cluster that enforces the "restricted" Pod Security Standard, what a first install needs, and what to check before an upgrade. The rest of the Kubernetes guide is in [Operations and deployment](operations.md#kubernetes-deployment).

## Build the image

**Do not use the published 2.3.0 image with these manifests.** It is what the Helm chart and `deploy/k8s/base` select until the next release, and it:

- sends `AEGIS_API_KEY`, your admin key, to the services Aegis fixes, instead of `AEGIS_SERVICE_KEY`
- does not explain storage it cannot use, as described under [Volume ownership](#volume-ownership)

Until the next release, build the image from a checkout that contains this page, and push it to a registry your cluster can read. Use the platform of your nodes:

```bash
image=registry.example.com/aegis
tag="$(git rev-parse --short HEAD)"
docker build --platform linux/amd64 -t "$image:$tag" .
docker push "$image:$tag"
```

With Helm, add this to every command below that installs or upgrades. For a private registry, set `imagePullSecrets` too:

```bash
--set image.repository="$image" --set image.tag="$tag"
```

With Kustomize, add the image to the overlay you apply. It then also covers the backup job and the demo services:

```yaml
images:
  - name: ghcr.io/underratedgitter/aegis
    newName: registry.example.com/aegis
    newTag: 1a2b3c4   # the tag you built
```

Remove these settings when you move to the next release.

## Pod security

With default settings, every pod of the Helm chart and of `deploy/k8s/base` passes the "restricted" standard, so you can enforce it on the namespace:

```bash
kubectl label namespace aegis pod-security.kubernetes.io/enforce=restricted
```

All pods run as uid and gid 10001. No container runs as root or adds a capability, unless you turn on [the ownership switch](#volume-ownership).

OpenShift has its own rules on top. Its default `restricted-v2` constraint refuses a fixed uid such as 10001, so bind the ServiceAccount the pods use to `nonroot-v2`. We have not tested Aegis on OpenShift.

## First install with Helm

One Secret is enough with the bundled catalog. `$image` and `$tag` are the ones you [built](#build-the-image):

```bash
kubectl create namespace aegis
kubectl -n aegis create secret generic aegis-secrets \
  --from-literal=AEGIS_API_KEY="$(openssl rand -hex 32)"
helm install aegis deploy/helm/aegis --namespace aegis \
  --set image.repository="$image" --set image.tag="$tag"
kubectl -n aegis rollout status deployment/aegis
```

Use `kubectl rollout status` instead of `helm install --wait`. Many storage classes create a volume only when a pod first uses it, so the backup claim stays `Pending` until the first nightly backup, and `--wait` runs into its timeout although Aegis is up.

## The key for watched services

`AEGIS_SERVICE_KEY` is what Aegis sends to the admin API of a service it may fix. It is needed only if a service in your catalog has an `admin_url`. The Helm chart does not read the catalog to find out; you tell it with `catalog.hasAdminUrl`:

| `catalog.hasAdminUrl` | If the Secret `aegis-service-secrets` is missing |
| --- | --- |
| `false`: no service has an `admin_url` | Aegis starts without it |
| `true`: at least one has | The pod waits in `CreateContainerConfigError`. `kubectl describe pod` names the missing Secret, and the notes `helm install` prints show how to create it |
| not set, with your own catalog (`catalog.content` or `config.AEGIS_CATALOG_PATH`) | The pod waits, as with `true` |
| not set, with the bundled demo catalog | Aegis starts without it |

So with a catalog of your own, either create the Secret or set `catalog.hasAdminUrl` to `false`. If `AEGIS_CATALOG_PATH` comes from a Secret, the chart cannot see it: set `catalog.hasAdminUrl` to `true` if a service has an `admin_url`. `secrets.existingServiceSecret` changes the name of the Secret.

To create it:

```bash
kubectl -n aegis create secret generic aegis-service-secrets \
  --from-literal=AEGIS_SERVICE_KEY="$(openssl rand -hex 32)"
```

Give the service the same key, and never `AEGIS_API_KEY`. A pod that is waiting for the Secret starts by itself. A running pod reads its Secrets and its catalog only when it starts. Helm restarts it when `catalog.content` changes. After changing a Secret, or a catalog file from anywhere else, run `kubectl -n aegis rollout restart deployment/aegis`.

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

There are two ways out:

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

The switch changes owners, not modes. If a file has a mode its owner cannot use, such as 0444, the message names the file and the `chmod` that fixes it.

## Other storage problems

When it starts, Aegis writes to its database once, and stops if that fails. The backup job gives the same reasons in its log:

| Message | What to do |
| --- | --- |
| `... is not writable by uid 10001` or `not readable` | See [Volume ownership](#volume-ownership), or run the `chmod` in the message |
| `... is on a read-only file system` | Mount the volume read-write. A disk that turned read-only by itself may be failing |
| `the volume at ... is full` | Make the volume larger or free some space |
| `... is damaged or not a SQLite database` | Move the file away and restore a backup |

The check says nothing about later. If the volume fills up or fails while Aegis runs, it keeps running, but cannot record incidents:

- The first detection cycle that has something to store and cannot is counted as failed. `/readyz` reports `degraded`, and the log gives the reason in the words above.
- If that goes on, `/readyz` answers 503 and the pod is no longer ready. The shipped alerts `AegisEngineNotOk`, `AegisEngineStalled` and `AegisNotReady` cover this.
- Aegis tries again every cycle and recovers by itself once it can write.

A quiet system stores little, so a full volume can go unnoticed until the next incident. Watch its size as well: the alert `AegisDataVolumeFilling` fires at 85 percent.

## Upgrading an existing installation

Take a backup first, then check three things while the old version still runs. The commands use the names of the Helm release `aegis`; with Kustomize the Deployment is called `control` and the CronJob `backup`.

### Image

Set the image you [built](#build-the-image). `--reuse-values` keeps an older `image.tag` if you had set one.

### Helm values

```bash
helm -n aegis get values aegis
```

Compare every key with `deploy/helm/aegis/values.yaml`. Helm accepts names a chart does not know, so a setting that did nothing before can start to work:

- `networkPolicy.egress` was ignored. It now takes `enabled` and `rules`. A plain list of rules is refused, so it cannot cut Aegis off by surprise. See [Outgoing connections](#outgoing-connections).
- `persistence.fixOwnership` was ignored. If it is `true`, a container runs as root.
- `networkPolicy.ingressFrom` must be a list of peers. Anything else is refused.
- Switches must be `true` or `false`, not text. `--set-string` and quotes in a values file make text, and Helm now stops with the name of the value.
- With your own catalog and no service Secret, the pod now waits. Set `catalog.hasAdminUrl` to `false` if no service has an `admin_url`.

### Files on the volumes

Earlier versions changed the owner of a volume to uid 10001 on every start. Most volumes are therefore fine. This lists what Aegis cannot read or write, and prints nothing if all is well:

```bash
kubectl -n aegis exec deployment/aegis -- \
  find /data \( ! -readable -o ! -writable -o -type d ! -executable \) -ls
```

- **Owned by another user**, for example from a restore that ran as root: change it on the storage side, or use the switch.
- **Owned by uid 10001 but with a mode such as 0444**: the switch does not change modes. Run `chmod u+rw` on the file with the same `kubectl exec`.

A `lost+found` directory that belongs to root is normal and does no harm.

You need the switch only if your storage ignores `fsGroup`, hands over volumes that only root can write, **and** one of these is true:

- No backup has run yet, so the backup volume still belongs to root. This prints the last successful backup:

  ```bash
  kubectl -n aegis get cronjob -o custom-columns=NAME:.metadata.name,LAST_SUCCESS:.status.lastSuccessfulTime
  ```

- The data or backup volume is new, for example after moving to another storage class.
- Something running as root, such as a manual restore, wrote to the volume after Aegis or the backup last started.

If you are not sure, upgrade without the switch. If Aegis cannot write to the volume, it stops with the message above and changes nothing, and you turn the switch on.

After the upgrade, test the backup volume without waiting for the night:

```bash
kubectl -n aegis create job --from=cronjob/aegis-backup check-backup
kubectl -n aegis logs --follow job/check-backup
```

Upgrade first and label the namespace afterwards. The pods of earlier releases are refused in a namespace that enforces "restricted".

## PostgreSQL

Turn the backup job off if you use PostgreSQL. It only covers SQLite, and it does not read `aegis-secrets`, so it cannot know that `AEGIS_DATABASE_URL` is set there. It then fails every night because there is no SQLite file, or, after a move from SQLite, keeps saving the old file and looks healthy.

With Helm, set `backup.enabled` to `false`. **This also deletes the backup volume**, so first copy the SQLite backups you want to keep.

With Kustomize, add this patch to your overlay. `kubectl apply` does not remove what is already there, so delete the running job once with `kubectl -n aegis delete cronjob backup`. The backup volume stays until you delete it.

```yaml
patches:
  - patch: |-
      $patch: delete
      apiVersion: batch/v1
      kind: CronJob
      metadata:
        name: backup
```

Then back PostgreSQL up yourself, with your provider's snapshots or on a schedule with `pg_dump`, and test a restore:

```bash
pg_dump --format=custom --file=aegis.dump "$AEGIS_DATABASE_URL"
```

## Restoring a backup in a restricted namespace

The helper pod in [Operations and deployment](operations.md) needs two additions before a namespace that enforces "restricted" accepts it. Add `seccompProfile: {type: RuntimeDefault}` to the pod's `securityContext`, and this to its container:

```yaml
securityContext:
  allowPrivilegeEscalation: false
  capabilities: {drop: [ALL]}
```

## Outgoing connections

The optional network policy limits incoming connections. It can also limit what Aegis connects to. This is off by default, needs a network plugin that enforces NetworkPolicy, and keeps DNS on port 53 open for you.

With Helm, switch it on and list the destinations. Everything you leave out is cut off, so the chart refuses an empty list:

```yaml
networkPolicy:
  enabled: true
  egress:
    enabled: true
    rules:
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
