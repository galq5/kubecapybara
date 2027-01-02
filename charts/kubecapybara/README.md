# kubecapybara Helm chart

[kubecapybara](https://github.com/galq5/kubecapybara) is eBPF observability for
Kubernetes in your terminal: pod-to-pod latency, DNS, CPU time breakdown,
crashes and rollouts, with no sidecars, no service mesh and no CNI lock-in. The
chart installs the agent DaemonSet, and optionally the hub and the controller.
You query it with the `kubectl capybara` plugin.

## Requirements

* Helm 3.8 or newer.
* x86_64 nodes with Linux 5.8 or newer, BTF (`/sys/kernel/btf/vmlinux`) and
  cgroup v2. Drop reasons need Linux 5.17.
* A namespace that allows privileged pods: the agent loads eBPF programs and
  runs with `hostPID` and, by default, `hostNetwork`. Read
  [what to know before deploying](https://github.com/galq5/kubecapybara/blob/main/SECURITY.md#what-to-know-before-deploying).

On clusters with other architectures, keep the agent on the x86_64 nodes with
`--set nodeSelector."kubernetes\.io/arch"=amd64`.

## Install

```bash
helm install capybara oci://ghcr.io/galq5/charts/kubecapybara \
  --namespace capybara --create-namespace
kubectl label ns capybara pod-security.kubernetes.io/enforce=privileged   # if PSA is enforced
```

Then download `kubectl-capybara` from the
[GitHub releases](https://github.com/galq5/kubecapybara/releases), put it on
your `PATH` and run:

```bash
kubectl capybara nodes     # which collectors run on each node
kubectl capybara doctor    # what is wrong right now
```

Installed in another namespace? Pass `--agent-namespace <ns>` to the CLI.

## Common values

| Value | Default | What it does |
|---|---|---|
| `rbac.viewers.groups` | `[]` | Groups that may use `kubectl capybara`; without the hub this includes `pods/proxy` in the namespace |
| `auth.existingSecret` | `""` | Secret with the API token (key `token`); needed with Argo CD and `helm template`, which would make a new token each time |
| `agent.l7` | `false` | HTTP/1.x and plaintext Postgres, MySQL and Redis tracing |
| `agent.files` | `false` | Slow file operations |
| `agent.voip.enabled` | `false` | SIP signalling and RTP media quality |
| `nodeSelector` | `{}` | Run the agent only on some nodes |
| `metrics.serviceMonitor.enabled` | `false` | ServiceMonitor for the Prometheus Operator |
| `metrics.prometheusRule.enabled` | `false` | Alerts on the agent metrics |
| `metrics.grafanaDashboard.enabled` | `false` | Grafana dashboard as a ConfigMap |
| `hub.enabled` | `false` | Aggregator for clusters of roughly 100 nodes and more |
| `controller.enabled` | `false` | Findings as `CapyFinding` objects, with Slack and webhook notifications |

See [values.yaml](https://github.com/galq5/kubecapybara/blob/main/charts/kubecapybara/values.yaml)
for every option.

## Upgrade and uninstall

```bash
helm upgrade capybara oci://ghcr.io/galq5/charts/kubecapybara \
  --namespace capybara --reset-then-reuse-values
helm uninstall capybara --namespace capybara
```

Helm neither upgrades nor deletes the `CapyFinding` CRD. The agents' history
stays in `/var/lib/capybara` on each node.

## License

[MIT](https://github.com/galq5/kubecapybara/blob/main/LICENSE). The eBPF
programs are dual licensed `GPL-2.0-only OR BSD-2-Clause`.
