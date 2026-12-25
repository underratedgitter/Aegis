# Kubernetes diagnostics

Read-only pod diagnostics that an investigation attaches to an incident. Off by default, works without an LLM, and never changes the cluster.

## What it reports

| Condition | Taken from |
| --- | --- |
| `CrashLoopBackOff` | Container waiting reason, restart count, last exit code |
| `OOMKilled` | Container's last termination, memory limit |
| `ImagePullBackOff`, `ErrImagePull` | Container waiting reason and image |
| `Unschedulable` | Pod condition `PodScheduled=False` and the scheduler's message |
| `Pending` | Any other pod that has not started after 2 minutes |
| `Evicted` | Failed pod with that reason, and the node's message |
| `RepeatedExits` | 3 or more restarts with a non-zero last exit; a running container only if that exit was in the last 15 minutes |
| `ReplicaFailure` | Deployment condition, when pods cannot be created (quota, admission) |

Each finding shows the workload, namespace, pod and container, the condition, the evidence (including up to 3 recent warning events), a timestamp where the API gives one, and manual steps. The suggested `kubectl` commands are for you to run; Aegis runs none.

## Which pods are read

- An alert incident: the Deployment of the catalog service named by the alert's `service` or `job` label. The alert's `namespace` and `pod` labels are not used.
- A detected incident: the Deployments of the services whose signals share its cause, at most 2, the one an automated fix would act on first.

For an alert incident, the findings are also listed as evidence and raise the confidence to medium. `OOMKilled`, `Evicted` and `RepeatedExits` do so only if they happened no more than an hour before the incident began, since Kubernetes keeps reporting them long afterwards. The hypothesis is never built from cluster data.

A service needs a `[services.kubernetes]` entry in the [catalog](catalog.md) with a `namespace` listed in `AEGIS_KUBERNETES_DIAGNOSTICS_NAMESPACES`. Only pods owned by that Deployment's ReplicaSets are reported.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `AEGIS_KUBERNETES_DIAGNOSTICS_ENABLED` | `false` | Turns diagnostics on |
| `AEGIS_KUBERNETES_DIAGNOSTICS_NAMESPACES` | empty | Comma-separated namespaces that may be read; required when on |

The API address, token and CA are `AEGIS_KUBERNETES_API_URL`, `AEGIS_KUBERNETES_TOKEN_FILE` and `AEGIS_KUBERNETES_CA_FILE`, shared with [remediation](remediation.md#kubernetes-remediation). Neither feature's switch or namespace list affects the other. Each request also shares `AEGIS_REMEDIATION_TIMEOUT_SECONDS`.

## Permissions

A namespaced Role in each listed namespace: `get` on `deployments`, `list` on `replicasets`, `pods` and `events`. No Secrets, pod logs, exec, attach, port-forward, writes or cluster-wide rights.

Kubernetes RBAC cannot limit a `list` to one workload, and a pod's spec includes its literal environment variables. Aegis keeps none of them, but whoever takes over the control plane pod could read them. Keep secrets in Secrets, and list only namespaces where that is acceptable.

### Helm

```yaml
kubernetesDiagnostics:
  enabled: true
  namespaces: [shop]
```

### Kustomize

Apply [`deploy/k8s/diagnostics`](../deploy/k8s/diagnostics/kustomization.yaml) after setting your namespaces in `component/configmap-patch.yaml`, then [`target-namespace/role.yaml`](../deploy/k8s/diagnostics/target-namespace/role.yaml) once per namespace (edit the namespace first). To use it with remediation, make an overlay with `resources: [../remediation]` and `components: [../diagnostics/component]`.

With outgoing network rules enabled, allow the API server.

To turn it off with Helm, set `kubernetesDiagnostics.enabled` to `false`. With Kustomize, apply your overlay without the component, then delete the `aegis-diagnostics` Role and RoleBinding in each namespace: `kubectl apply` leaves them behind.

## Limits and failures

One diagnosis reads at most 100 objects per list, 2 MiB per answer and events for 5 pods, lists at most 10 findings, and stops starting requests after 15 seconds (20 for all the diagnoses of one investigation). A read that fails (no permission, timeout, too large, unexpected data) is reported as unknown, never as healthy. Messages from the cluster are clipped and passed through the same credential redaction as logs. They are not sent to an AI provider.

The result is what the API showed when the investigation ran. Events expire (by default after an hour), and pods replaced since the alert fired are gone.
