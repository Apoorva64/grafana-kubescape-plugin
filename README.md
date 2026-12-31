# Kubescape Security for Grafana

`apoorva64-kubescape-app` is a self-hosted Grafana app plugin with a Go backend and React frontend. It gives read-only visibility into **Kubescape Storage** vulnerability and compliance scan records through immutable in-memory snapshots.

- **No database, Redis, Prometheus, external SaaS or extra application service** is required.
- **No browser request reads Kubernetes.** Navigation, filtering, sorting, pagination, expansion and detail requests are served from in-memory snapshots.
- **One Grafana app instance and organization represents one cluster.**
- **Read-only by design:** the backend discovers Storage resources and performs bounded `LIST`/`GET` requests against `spdx.softwarecomposition.kubescape.io/v1beta1`; the operator-only System view also performs bounded read-only `LIST` requests for `batch/v1` scan CronJobs and Jobs in the Kubescape namespace.

![Kubescape Security overview](docs/screenshots/overview.png)

## Features

### Overview
- Default app page combining vulnerability and compliance statistics for the same namespace/kind scope.
- Shows cluster scope, freshness/scan age, newest/oldest scan timestamps, sync status, vulnerability severity/fix charts, observed compliance score, failed evaluations by severity, framework selector and evidence completeness.
- Includes an initial-sync progress bar and an operator-gated **Sync now** action.

### Vulnerabilities
- Dedicated tabs for **CVEs**, **Workloads**, **Images**, **Namespaces** and **Diagnostics**.
- Summary charts: distinct image findings by severity and fix availability, affected images/workloads, package variants, container exposures and observed scan coverage.
- Server-side filtering by namespace, kind, severity, fix availability, runtime relevance and search text.
- Server-side sorting and pagination on every tab.
- Dedicated detail pages with inverse views, Grafana breadcrumbs and sortable child tabs:
  - **CVE detail:** Overview, Packages, Images, Workloads, Namespaces.
  - **Package detail:** Overview, CVEs, Images, Workloads, Findings, Exposures.
  - **Image detail:** Overview, CVEs, Workloads, Findings, Exposures, Namespaces.
  - **Workload detail:** Overview, Containers, Images, CVEs, Findings, Exposures.
  - **Namespace detail:** Overview, CVEs, Workloads, Images, Diagnostics.
  - **Diagnostic detail:** target, reason, outcome, container, next step and related links.
- Six severity buckets (`Critical`, `High`, `Medium`, `Low`, `Negligible`, `Unknown`), highest-severity normalization, CVSS selection, fix availability and version lists, nullable per-exposure runtime relevance, coverage and diagnostics.

### Compliance
- Bundled deterministic catalog: **11 frameworks / 295 controls** (the `allcontrols` framework contains 294; `C-0327` belongs only to `agent-runtime-hardening`), pinned at revision `87c3605d0c85901a734eb5ae43152c85bcaf4ecb`.
- Framework cards plus **_All observed controls** selection; namespace/kind/framework define the scored population.
- Equal-weight per-control observed compliance score, fully passed controls, failed evaluations by severity, failed resources, skipped/unscored controls and evidence completeness.
- Tabs for **Controls**, **Resources** and **Evaluations** with server-side search, severity/status filters, sorting and pagination.
- Dedicated detail pages:
  - **Control detail:** summary, documentation, remediation summary and inverse evaluations.
  - **Resource detail:** target facts, evaluation counts, failed severity, related targets and inverse evaluations.
  - **Evaluation detail:** evaluation facts, evidence state, sanitized rule paths, reviewed catalog guidance, withheld markers and copy-remediation action.
  - **Compliance namespace detail:** Overview, Controls, Resources and Evaluations for a namespace.
- Compliance namespace links from Compliance tables stay inside the Compliance section. Grafana's built-in top-bar breadcrumbs show the path to every detail view.

### System
The **System** tab is a read-only operations view for the Kubescape scan pipeline on the current Grafana replica. It separates live work from historical scan results so an operator can quickly tell whether scanners are running, scheduled, successful or failing, without leaving Grafana or triggering a scan.

![Kubescape System view](docs/screenshots/system.png)

- **Currently running scans:** live, auto-refreshing progress for active scan reconciliation (phase, processed/total records and percentage), with an explicit idle state when nothing is running.
- **Scan CronJobs:** reads Kubescape posture (`kubescape-scheduler`) and vulnerability (`kubevuln-scheduler`) scan schedules from `batch/v1` CronJobs in the Kubescape namespace, showing schedule/timezone, suspension, active job count, last schedule/success and the latest job result. Failed latest runs include the reason and message.
- **Kubescape vulnerability scans and results:** reads `batch/v1` Jobs in the Kubescape namespace and shows posture and vulnerability scan results with status (`Complete`, `Failed`, `Running`, `Pending`), owning CronJob, start/completion times, duration, succeeded/failed/active counts and failure/result details.
- **System and sources:** cluster/profile/replica facts, Storage reachability, Kubernetes version, operator namespace, publication timestamps, sync-domain state/pending/interval/warnings and source availability/version mode/error codes.
- **Access and safety:** operator-gated like status/sync controls; non-operator roles see a clear access-required message. The view only reads `batch/v1` CronJobs/Jobs and never reads pods, logs, secrets or triggers Kubescape scans.

### Security, consistency and operations
- Profile-scoped authorization: effective namespaces are `ceiling ∩ role grant ∩ requested`, with explicit cluster-scope, unrestricted and operator flags. Missing or mismatched identity fails closed.
- Scoped content revisions detect changed data and return `409 revision_changed` without row data.
- Bounded background reconciliation with source discovery, metadata `LIST` polling, on-change detail `GET`s, retry handling, token-bucket rate limiting, bounded decode/response sizes and per-domain snapshots.
- Truthful states: `ready`, `partial`, `empty`, `stale`, `initializing`, `sync_unavailable`, `source_access_denied` and invalid configuration are distinct.
- Sanitized browser/API output: raw reports, credentials, kubeconfigs, token material, `fixPathValue` and `fixCommand` never reach the browser.
- Prometheus metrics under the `kubescape_plugin_` prefix and OpenTelemetry tracing through Grafana's plugin SDK.

## Screenshots

| Overview | Vulnerabilities |
| --- | --- |
| ![Overview](docs/screenshots/overview.png) | ![Vulnerabilities](docs/screenshots/vulnerabilities.png) |
| **CVE detail** | **Package detail** |
| ![CVE detail](docs/screenshots/cve-detail.png) | ![Package detail](docs/screenshots/package-detail.png) |
| **Compliance** | **Evaluation evidence** |
| ![Compliance](docs/screenshots/compliance.png) | ![Evaluation evidence](docs/screenshots/evaluation-evidence.png) |
| **Workload detail** | **Compliance namespace** |
| ![Workload detail](docs/screenshots/workload-detail.png) | ![Compliance namespace](docs/screenshots/compliance-namespace.png) |
| **System** | |
| ![System](docs/screenshots/system.png) | |

## Requirements

- **Grafana** `>= 13.2.0` with app backend support. Verified with Grafana `13.2.0` and the Grafana Community Helm chart `15.5.3` (Grafana `13.4.1`).
- **Kubescape Storage** with the `spdx.softwarecomposition.kubescape.io/v1beta1` API and generated scan records. The decoder targets Storage `v0.0.451` schemas.
- A read-only Kubernetes identity for the plugin (in-cluster ServiceAccount or mounted kubeconfig).
- For building and tests: Go `1.27.x`, Node `26.4.0`, npm with the checked-in lockfile, Docker for local/E2E Grafana, and Kubernetes with Kubescape Storage for live verification.

## Quick start: Docker Compose sandbox

The repository includes a complete self-contained sandbox. From the repository root:

```bash
docker compose up --build
```

This builds the plugin and Grafana image, starts a single-node **k3s** cluster container, installs **Kubescape operator 1.43.0** in that cluster, deploys intentionally vulnerable and misconfigured workloads, triggers posture and vulnerability scans, and starts Grafana with the plugin connected through a generated read-only kubeconfig.

What the sandbox creates:

- **`cluster`** — privileged `rancher/k3s:v1.31.1-k3s1` container (Traefik, ServiceLB and metrics-server disabled). State is kept in the `k3s-data` volume.
- **`bootstrap`** — one-shot helper container that:
  - writes the internal Grafana kubeconfig to the shared volume;
  - applies `sandbox/demo-workloads.yaml` containing vulnerable images (`httpd:2.4.49`, `nginx:1.14.2`, `redis:6.2.6`, `busybox:1.28`) with insecure pod settings (privileged, root user, host networking/PID, added capabilities, missing limits, etc.);
  - installs the pinned `sandbox/charts/kubescape-operator-1.43.0.tgz` chart with minimal continuous-scanning values;
  - triggers Kubescape posture and vulnerability scans;
  - waits until Storage contains vulnerability reports with real matches and compliance summaries with failed controls, then exits successfully.
- **`grafana`** — Grafana `13.2.0` with plugin **1.0.27** built into the image. It mounts the generated kubeconfig and `sandbox/provisioning/plugins/apps.yaml`, which supplies the sandbox deployment profile in Grafana `jsonData.profile` (sanitized evidence, wildcard namespace ceiling, Admin/Editor/Viewer bindings). Grafana data persists in the `grafana-data` volume (`GF_PATHS_DATA=/var/lib/grafana/data`).

Open **http://localhost:3000** and log in with **`admin` / `admin`**. The Overview, Vulnerabilities and Compliance views populate after the plugin's first in-memory sync.

```bash
# Follow the one-shot bootstrap progress (first run takes several minutes)
docker compose logs -f bootstrap

# Check containers
docker compose ps

# Inspect the sandbox cluster
docker compose exec cluster kubectl get pods -A
docker compose exec cluster kubectl get vulnerabilitymanifestsummaries -A
docker compose exec cluster kubectl get workloadconfigurationscansummaries -A

# Stop containers but keep cluster/Grafana state
docker compose down

# Reset everything (cluster, scans and Grafana data)
docker compose down -v
```

Notes:

- The first run builds the frontend/backend and Grafana image, pulls Kubescape images, and downloads the Grype vulnerability database; expect roughly **5–10 minutes** depending on network speed. Later runs are much faster because `k3s-data`, `grafana-data` and the shared kubeconfig volume persist.
- **Docker Compose v2** is required. The k3s container is `privileged` because it runs Kubernetes inside Docker. Allow roughly 6–8 GB RAM for the sandbox.
- Override the host Grafana port with `SANDBOX_GRAFANA_PORT=3001 docker compose up --build`. Increase the scan wait timeout with `SANDBOX_SCAN_TIMEOUT_SECONDS=1200`.
- The sandbox is for local evaluation/development only. It uses a privileged k3s container, default Grafana credentials, unsigned plugin loading and deliberately vulnerable workloads. Do not expose it to untrusted networks.
- The lightweight Playwright/E2E stack remains available separately with `docker compose -f docker-compose.e2e.yaml up -d --build`.

## Install and configure

1. Install the plugin ZIP or load the built plugin directory as described below.
2. Configure the deployment profile in Grafana plugin `jsonData.profile` (see `provisioning/plugins/apps.yaml` for an in-cluster example and `sandbox/provisioning/plugins/apps.yaml` for a mounted-kubeconfig example).
3. Provide a read-only Kubernetes identity:
   - `connectionMode: in-cluster` uses the Grafana pod's service account and projected token.
   - `connectionMode: mounted-kubeconfig` uses `credential.kubeconfigPath`, `credential.context` and `credential.allowedRoot`.
4. Grant read-only RBAC for the Storage resources listed in [Kubernetes permissions](#kubernetes-permissions).
5. Provision or enable the app in the trusted Grafana organization.

The Configuration page (`Administration → Plugins → Kubescape Security`) only edits the optional plain-text **cluster display name** (up to 80 characters). Saving preserves existing `jsonData.profile` settings. Kubeconfig uploads, secrets and credential editors are not exposed there.

### Install from a ZIP

Build the frontend and the platform backend binary, then package `dist/` with a single top-level directory named `apoorva64-kubescape-app`:

```bash
npm ci
npm run build

# Build the Go backend for the Grafana host platform (Linux/amd64 shown).
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/gpx_backend ./pkg
cp dist/gpx_backend dist/gpx_backend_linux_amd64

VERSION=$(node -p "require('./package.json').version")
TMPDIR=$(mktemp -d)
mkdir -p "$TMPDIR/apoorva64-kubescape-app"
cp -a dist/. "$TMPDIR/apoorva64-kubescape-app/"
(cd "$TMPDIR" && zip -qr "apoorva64-kubescape-app-${VERSION}.zip" apoorva64-kubescape-app)
mv "$TMPDIR/apoorva64-kubescape-app-${VERSION}.zip" .
rm -rf "$TMPDIR"
```

The ZIP must contain `plugin.json`, `module.js`, frontend assets, `gpx_backend` and the platform-suffixed backend binary at the plugin root, never nested under `dist/`.

Install on a standalone Grafana host:

```bash
PLUGINS_DIR="${GRAFANA_PLUGINS_DIR:-/var/lib/grafana/plugins}"
sudo rm -rf "${PLUGINS_DIR}/apoorva64-kubescape-app"
sudo unzip -q apoorva64-kubescape-app-1.0.27.zip -d "${PLUGINS_DIR}"
sudo chown -R grafana:grafana "${PLUGINS_DIR}/apoorva64-kubescape-app"
sudo chmod +x "${PLUGINS_DIR}/apoorva64-kubescape-app"/gpx_backend*
sudo systemctl restart grafana-server
```

For development or self-hosted unsigned builds, set `GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS=apoorva64-kubescape-app`. Use `npm run sign` for signed distribution builds.

### Install from a GitHub Release in Docker

```bash
docker run -d --name grafana -p 3000:3000 \
  -e "GF_PLUGINS_PREINSTALL=apoorva64-kubescape-app@1.0.27@https://github.com/Apoorva64/grafana-kubescape-plugin/releases/download/v1.0.27/apoorva64-kubescape-app-1.0.27.zip" \
  -e "GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS=apoorva64-kubescape-app" \
  -v grafana-data:/var/lib/grafana \
  grafana/grafana:13.2.0
```

Keep `/var/lib/grafana` persistent so the installed plugin survives container restarts. Omit `GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS` for a Grafana-signed release.

### Install with Helm

The release workflow publishes a versioned ZIP asset:

```text
https://github.com/Apoorva64/grafana-kubescape-plugin/releases/download/v1.0.27/apoorva64-kubescape-app-1.0.27.zip
```

The example below uses the Grafana Community Helm chart and runs Grafana in `observability` with a chart-managed ServiceAccount and read-only Storage RBAC.

1. Create the namespace:

```bash
kubectl create namespace observability
```

2. Provision the plugin profile from `provisioning/plugins/apps.yaml` (edit `kubeContextNamespace`, `namespaceCeiling` and bindings if needed):

```bash
kubectl create configmap kubescape-plugin-provisioning -n observability \
  --from-file=apps.yaml=provisioning/plugins/apps.yaml \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl label configmap kubescape-plugin-provisioning -n observability \
  grafana_plugin=1 --overwrite
```

`kubeContextNamespace` is Grafana's plugin context namespace, normally `default` for self-hosted Grafana; it is not the Kubernetes namespace of the Grafana pod. Change it only if your Grafana reports a different context namespace.

3. Create `values-kubescape.yaml`:

```yaml
serviceAccount:
  create: true
  # Optional; defaults to the Helm release fullname. The chart RBAC binding
  # targets this chart-managed ServiceAccount.
  name: grafana-kubescape-reader
automountServiceAccountToken: true

rbac:
  create: true
  extraClusterRoleRules:
    - apiGroups: ["spdx.softwarecomposition.kubescape.io"]
      resources:
        - vulnerabilitymanifestsummaries
        - vulnerabilitymanifests
        - workloadconfigurationscansummaries
      verbs: ["get", "list"]
    # Included for evidenceMode: sanitized (the default profile mode).
    # Remove this rule if the profile explicitly sets evidenceMode: disabled.
    - apiGroups: ["spdx.softwarecomposition.kubescape.io"]
      resources:
        - workloadconfigurationscans
      verbs: ["get", "list"]
    # Read-only scan CronJobs and Jobs for the System tab.
    - apiGroups: ["batch"]
      resources:
        - cronjobs
        - jobs
      verbs: ["get", "list"]

plugins:
  # Format: <plugin ID>@<plugin version>@<plugin ZIP URL>
  - apoorva64-kubescape-app@1.0.27@https://github.com/Apoorva64/grafana-kubescape-plugin/releases/download/v1.0.27/apoorva64-kubescape-app-1.0.27.zip

env:
  # Remove for a Grafana-signed release.
  GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS: apoorva64-kubescape-app

sidecar:
  plugins:
    enabled: true
    label: grafana_plugin
    labelValue: "1"
    resource: configmap
```

4. Install or upgrade Grafana:

```bash
helm repo add grafana-community https://grafana-community.github.io/helm-charts/
helm repo update
helm upgrade --install grafana grafana-community/grafana \
  --namespace observability \
  --create-namespace \
  -f values-kubescape.yaml
```

5. Verify the installation:

```bash
kubectl logs -n observability deploy/grafana -c grafana | grep -i kubescape
kubectl exec -n observability deploy/grafana -- ls /var/lib/grafana/plugins/apoorva64-kubescape-app
```

Then open **Administration → Plugins → Kubescape Security** or `/a/apoorva64-kubescape-app/overview`.

Notes:

- `sidecar.plugins` watches the labeled ConfigMap and reloads `apps.yaml` dynamically. For a static mount, ensure the plugin is installed before Grafana starts.
- `serviceAccount.create: true` makes Helm create and use the ServiceAccount named by `serviceAccount.name` (or the release fullname). `rbac.create: true` plus `rbac.extraClusterRoleRules` creates the ClusterRole and binds it to that chart-managed ServiceAccount in the release namespace. Keep `automountServiceAccountToken: true`. Do not set `rbac.namespaced: true` for cluster-wide Storage reads.
- In-cluster mode does not need a kubeconfig. For mounted-kubeconfig mode, add a Secret volume and set `connectionMode: mounted-kubeconfig` and the `credential` block in the profile ConfigMap.
- Grafana filters general environment variables for backend plugin subprocesses. In-cluster mode falls back to `https://kubernetes.default.svc:443` when `KUBERNETES_SERVICE_HOST` / `KUBERNETES_SERVICE_PORT` are absent.
- The deprecated `grafana/grafana` Helm chart defaults to Grafana 12.x, below the plugin's `>= 13.2.0` requirement. Use `grafana-community/grafana` or a Grafana image meeting the requirement.
- If referencing the release ZIP through a ConfigMap or deployment, use `apoorva64-kubescape-app@1.0.27@<ZIP URL>` with your internal URL as needed.

### App routes

- `/a/apoorva64-kubescape-app/overview` — default overview
- `/a/apoorva64-kubescape-app/vulnerabilities` — CVEs, Workloads, Images, Namespaces, Diagnostics
- `/a/apoorva64-kubescape-app/vulnerabilities/cves/{id}`
- `/a/apoorva64-kubescape-app/vulnerabilities/packages/{id}`
- `/a/apoorva64-kubescape-app/vulnerabilities/images/{id}`
- `/a/apoorva64-kubescape-app/vulnerabilities/workloads/{id}`
- `/a/apoorva64-kubescape-app/vulnerabilities/namespaces/{name}`
- `/a/apoorva64-kubescape-app/vulnerabilities/diagnostics/{id}`
- `/a/apoorva64-kubescape-app/compliance` — Controls, Resources, Evaluations
- `/a/apoorva64-kubescape-app/compliance/controls/{id}`
- `/a/apoorva64-kubescape-app/compliance/resources/{id}`
- `/a/apoorva64-kubescape-app/compliance/evaluations/{id}`
- `/a/apoorva64-kubescape-app/compliance/namespaces/{name}`
- `/a/apoorva64-kubescape-app/system` — Kubescape system status, running scan progress, sync domains and sources
- `/plugins/apoorva64-kubescape-app` — Configuration

## Deployment profile

Deployment profiles are stored only in Grafana plugin `jsonData.profile` (or profile fields supplied directly in `jsonData` alongside `clusterName`). `jsonData` also accepts an optional plain-text `clusterName` (up to 80 characters) that overrides `displayName`. Unknown keys, kubeconfig uploads, executable credential plugins and invalid policy values fail closed. Startup fails with `invalid_config` if `jsonData.profile` is missing or invalid. Changing Grafana plugin settings creates a fresh instance/runtime boundary; there is no environment-variable or mounted profile file override.

Complete validated examples:
- [`provisioning/plugins/apps.yaml`](provisioning/plugins/apps.yaml) — in-cluster ServiceAccount profile
- [`sandbox/provisioning/plugins/apps.yaml`](sandbox/provisioning/plugins/apps.yaml) — mounted-kubeconfig sandbox profile
- [`tests/provisioning/plugins/apps.yaml`](tests/provisioning/plugins/apps.yaml) — cluster-free E2E profile

| Field | Behavior |
| --- | --- |
| `profileId`, `clusterId`, `appId` | Required stable IDs; `appId` must be `apoorva64-kubescape-app`. |
| `kubeContextNamespace` | Exact trusted Grafana plugin context namespace. Mismatch denies all resource requests. |
| `connectionMode` | `in-cluster` or `mounted-kubeconfig`. `dev-local` is only available in isolation builds compiled with `-tags devlocal`. |
| `kubescapeNamespace` | Default `kubescape`; used for report namespace fallback, not as a target namespace grant. |
| `displayName` | Friendly cluster label (up to 80 characters), overridden by `clusterName` when set. |
| `policyGeneration` | Stable generation token; authorization changes participate in scoped revisions and runtime reload detection. |
| `namespaceCeiling` | Nonempty explicit namespace list, or sole `["*"]` for all namespaces visible to the Kubernetes identity. |
| `bindings` | Required explicit `Admin` binding plus optional `Editor`/`Viewer` bindings. Each binding lists exact namespaces inside the ceiling or sole `["*"]`, plus `clusterScoped`, `unrestricted` and `operate`. `operate` requires `unrestricted: true`. No implicit role inheritance or group parsing. |
| `evidenceMode` | `sanitized` (default; reads WCS evidence) or `disabled` (summaries and catalog guidance only). |
| `credential` | Only for mounted-kubeconfig mode: absolute `kubeconfigPath`, explicit `context` and absolute `allowedRoot`. Paths are resolved without breaking projected-secret rotation symlinks; escaping paths, exec/auth plugins, basic auth, impersonation, proxies, insecure TLS, missing CA, non-loopback HTTP and file references outside the mount are rejected. |
| `sync` | Source intervals, discovery/revalidation, stale-serving horizon, old-scan threshold, pass budgets and sync cooldown. Defaults: VMS 60s, VM 120s, WCSS 120s, WCS 120s, discovery 900s, revalidation 900s, stale-serve 1800s, old-scan 86400s, initial budget 600s, regular budget 180s, enrichment slice 30s, cooldown 60s. |
| `limits` | Shared rate/burst, GET workers, heavy/enrichment workers, list/object/decode byte bounds, timeouts, response/request/sync-body caps, query concurrency and waiters. Defaults and supported maxima are documented in the provisioning examples; for large clusters raise `requestsPerSecond` up to 100, `burst` up to 200, `getWorkers` up to 16 and `heavyGetWorkers` up to 8. |

### Kubernetes permissions

Grant only `get` and `list` on:

- `vulnerabilitymanifestsummaries` (required for vulnerabilities)
- `vulnerabilitymanifests` (required for vulnerabilities)
- `workloadconfigurationscansummaries` (required for compliance)
- `workloadconfigurationscans` (optional; required only when evidence collection is enabled with `evidenceMode: sanitized`)
- `batch/v1` `cronjobs` and `jobs` in the Kubescape operator namespace (read-only; used by the System tab to show scan schedules, running/failed Jobs and failure details)

No `watch`, mutation verbs, pod/secret/node reads, token issuance or `operatorcommands` are requested. Optional `vulnerabilitysummaries` and `configurationscansummaries` sources are disabled in the baseline and excluded from reconciliation. For non-Helm deployments, [`deploy/rbac.yaml`](deploy/rbac.yaml) contains a dedicated read-only ServiceAccount plus ClusterRole/ClusterRoleBinding.

## Data definitions and scoring

### Vulnerabilities

- Counting units are hierarchical: `uniqueAdvisories ≤ packageVariants ≤ imageFindings ≤ exposures`. Affected images and workloads are distinct visible identities over the same authorized associations.
- Severity uses all six buckets. Unrecognized values become `Unknown` with a diagnostic; conflicting severities keep the highest recognized severity and set `conflictingEvidence`.
- CVSS reads finite `metrics.baseScore` in `[0,10]` (zero is valid); the highest valid score wins, with version precedence then deterministic source tie-breaking. `epss` and `exploitable` are always `null` (not fetched).
- Fix availability normalizes `fixed`, `not-fixed`/`wont-fix` and version lists; contradictory evidence becomes unknown. Fixed versions are not sorted into a prescribed upgrade order.
- Report association validates namespaces, digests, platforms and scan IDs. A summary can reference a report through `vulnerabilitiesRef.all` and optionally `relevant`; fallback by digest/namespace requires corroborating evidence. Unresolved observations remain visible as diagnostics/unresolved coverage rather than being treated as clean.
- `inUse` is per container exposure: true/false only when a verified relevant report supports the decision, otherwise `null`.
- Coverage is over distinct authorized container observations from VMS: `analyzed / observed`, with pending, unsupported, failed and unresolved buckets. `coveragePercent: null` is distinct from `0`.

### Compliance

- Evaluations come from WCSS controls. One current evaluation is selected per resource+control; rules do not multiply evaluation counts. Passed/failed/skipped/excepted/other outcomes are normalized case-insensitively, with sub-status preserved.
- **Observed compliance** is the equal-weight mean of per-control score fractions: `mean(100 × passed / (passed + failed))` over evaluated controls, rounded once to two decimals. It is not resource-weighted or `scoreFactor`-weighted.
- `All observed controls` uses observed control IDs and `scoreSource: observed-controls`; a selected framework uses catalog membership and `scoreSource: catalog-reconstructed`. `upstreamComplianceScore` is always `null`.
- The catalog contains 11 frameworks and 295 control IDs in the union; `allcontrols` contains 294 (`C-0327` is only in `agent-runtime-hardening`). Catalog revision is pinned.
- **Evidence:** when `evidenceMode: sanitized`, WCS objects are fetched in the background for failed evaluations in the authorized scope and joined by trusted target identity plus matching scan time. Duplicate WCS objects are disambiguated by matching the selected WCSS storage key when possible, otherwise withheld. Evidence states are `ready`, `pending`, `withheld`, `unavailable` or `disabled`; failed-evaluation counts sum to failed evaluations.
- Sanitized evidence items expose only safe rule names and field paths (including numeric indexes and Kubernetes-style map keys such as `metadata.labels[pod-security.kubernetes.io/enforce]`), plus reviewed catalog guidance. `fixPathValue`, `fixCommand`, unsanitized paths and unreviewed text are discarded. Rules with empty path details still show their safe rule name and catalog guidance. Withheld/unsafe entries show an explicit withheld marker and catalog guidance in the Evaluation detail view.

## States, limits and API

- **Revision tokens:** every response includes an opaque deterministic `meta.revision` scoped to domain, cluster, authorization projection, inventory filters, schema rules and catalog. Sending a stale token for the same scope returns `409 revision_changed` without rows.
- **Freshness:** `meta.generatedAt` is request time; `lastSyncAt` advances only after complete required inventories/primary payloads; `scanAge` (`current`, `old`, `mixed`, `unknown`) and last/oldest scan timestamps come from visible producer scan times.
- **Domain states:** `ready`, `partial`, `empty`, `stale`; HTTP gates return `503` `initializing` (no initial publication), `sync_unavailable` (before initial availability or after stale horizon), `source_access_denied` (required source denied, views withdrawn) or `invalid_config` (profile missing/invalid).
- **Background sync:** source discovery plus metadata `LIST` polling, per-object UID/resourceVersion/version-fingerprint checks, detail GETs only for new/changed/referenced objects, retry/410 handling, concurrent vulnerability and compliance pipelines, first-sync progress, stale serving until `staleServeSeconds` (default 30 min), and snapshot reuse when content fingerprints are unchanged.
- **API:** base path `/api/plugins/apoorva64-kubescape-app/resources/v1`; `Cache-Control: no-store` and JSON `application/json`; errors use `{"error":{"code","message","requestId"}}` with stable HTTP mappings (`400` invalid request/filter, `401` unauthenticated, `403` forbidden, `404` not found, `405` method not allowed, `409` revision_changed, `413` request_too_large, `414` uri_too_long, `422` response_too_large, `429` rate_limited, `500` internal_error, `503` initializing/sync_unavailable/source_access_denied/invalid_config, `504` query_timeout).
- **Pagination/filtering:** default page size 50, maximum 200; search up to 128 characters; up to 50 namespace/kind filters and 6 severity values; repeated query values sorted/deduplicated; unknown or duplicate scalar query parameters fail closed.
- **Routes:**
  - Vulnerabilities: `summary`, `ranking`, `cves`, `cves/{id}`, `cves/{id}/packages|images|workloads`, `packages/{id}`, `images`, `images/{id}`, `workloads`, `workloads/{id}`, `workloads/{id}/containers`, `findings`, `exposures`, `namespaces`, `diagnostics`.
  - Compliance: `summary`, `frameworks`, `controls`, `controls/{id}`, `resources`, `resources/{id}`, `evaluations`, `evaluations/{id}/evidence`.
  - Selectors: `GET /filters?domain=...&field=...`.
  - Operator-only (requires explicit operate + unrestricted binding): `GET /status`, `GET /sync`, `POST /sync` with `{}` (returns `202` or `429` with `Retry-After`; coalesces one follow-up).
  - Wire contract: [`docs/kubescape-security.openapi.yaml`](docs/kubescape-security.openapi.yaml). Implementation details: [`docs/SPEC.md`](docs/SPEC.md).
- **Default bounds:** 10 req/s burst 20, 4 GET workers, 2 heavy GET workers, 1 enrichment worker; LIST page 200, 20,000 objects/source, 16 MiB list page, 32 MiB object, 128 MiB concurrent decode reservation (reserved from `Content-Length` when known), 5/15/30 s health/list/get timeouts, 5 s query timeout, 2 MiB response cap, 8 KiB request target cap, 1 KiB sync body cap, 16 concurrent queries + 32 waiters, 60 s sync cooldown.

## Metrics and tracing

The backend registers Prometheus metrics under the `kubescape_plugin_` prefix through the SDK collector path:

- Sync: `sync_total`, `sync_duration_seconds`, `sync_last_success_timestamp_seconds`, `sync_objects_total`, `sync_pending_objects`
- Kubernetes/Storage: `kubernetes_requests_total`, `kubernetes_request_duration_seconds`, `kubernetes_decoded_bytes_total`, `limiter_wait_seconds`, `kubernetes_throttled_total`, `cache_entries`, `cache_lookups_total`, `rejected_objects_total`
- Snapshot/query/auth: `snapshot_build_duration_seconds`, `snapshot_publications_total`, `snapshot_content_age_seconds`, `inventory_age_seconds`, `query_duration_seconds`, `query_response_bytes`, `query_errors_total`, `authz_denied_total`, `revision_conflicts_total`

Labels are bounded route/resource/domain/result values; no CVE IDs, namespaces, users, object names, URLs, digests or revision tokens are labels. Audit logs record fixed configuration/sync/authorization event names and safe identity diagnostics without raw parameters.

OpenTelemetry tracing is wired through the Grafana plugin SDK. Enable OTLP tracing in Grafana and for the plugin:

```ini
[tracing.opentelemetry.otlp]
address = otel-collector:4317
propagation = w3c

[plugin.apoorva64-kubescape-app]
tracing = true
```

Helm equivalent:

```yaml
grafana.ini:
  tracing.opentelemetry.otlp:
    address: otel-collector.observability:4317
    propagation: w3c
  plugin.apoorva64-kubescape-app:
    tracing: true
```

Spans cover plugin initialization/runtime build/profile reload/health checks, API requests and authorization outcomes, query preparation/execution, sync passes/discovery/inventory/fetch/snapshot publication, and Kubernetes Storage HTTP requests with W3C `traceparent` propagation. Attributes use bounded route/source/domain/result/count values only.

## Logs, health and troubleshooting

Plugin logs use the `plugin.apoorva64-kubescape-app` logger.

```bash
# Docker
docker logs -f <grafana-container> 2>&1 | grep -E 'apoorva64-kubescape-app|kubescape'

# Kubernetes / Helm
kubectl logs -n observability deploy/grafana -c grafana -f \
  | grep -E 'apoorva64-kubescape-app|kubescape'

# Plugin backend health (no operator permission required; bounded discovery check)
curl -sS -u admin:admin \
  http://localhost:3000/api/plugins/apoorva64-kubescape-app/health

# Operator-only source/domain status and sync state
curl -sS -u admin:admin \
  http://localhost:3000/api/plugins/apoorva64-kubescape-app/resources/v1/status
curl -sS -u admin:admin \
  http://localhost:3000/api/plugins/apoorva64-kubescape-app/resources/v1/sync
```

| Symptom | First check | Safe action |
| --- | --- | --- |
| App stays initializing | Discovery/primary LIST RBAC, backend logs, source pending counts | Verify profile credentials/namespace and wait for the first pass; avoid repeated forced syncs. |
| Health says storage unreachable/denied | Mounted credential or ServiceAccount, CA, API group discovery | Fix RBAC/credential rotation; keep profile fail-closed. |
| No CVEs despite summaries | `vulnerabilitiesRef.all`, digest compatibility, VM GET permission | Inspect Diagnostics (unresolved reasons); do not enable tag-only joins. |
| Compliance controls have no paths | `evidenceMode`, WCS RBAC, scan-time match, sanitizer rejections | Keep redaction; review WCS availability/generation. Rule names and catalog guidance remain visible where possible. |
| Empty view after storage restart | VMS/WCSS source records and scan status | Wait for producer scans; the app cannot reconstruct lost scan data. |
| Counts differ across replicas | Scoped revision and filters | Refresh; each replica has independent in-memory state, so use session affinity if strict cross-replica consistency is needed. |
| Sync now rate limited (429) | Cooldown and active queue | Wait for `Retry-After`; one follow-up is coalesced automatically. |

### Rollback and upgrade

There is no persistent store to migrate. To roll back, disable the app route/plugin, restore the previous signed package and compatible profile/catalog pair, and let memory rebuild. Do not restore arbitrary kubeconfig paths or legacy settings as a rollback shortcut. Rotate credentials through the deployment mechanism; invalid policy fails closed until repaired.

## Known limitations

- No history/trends, first-seen dates, EPSS, observed exploitation or risk scoring beyond the documented severity/CVSS display rules.
- No live workload/pod/namespace inventory, registry inventory, SBOM browser or scan triggering; only scan records observed in Kubescape Storage appear.
- Optional `vulnerabilitysummaries` and `configurationscansummaries` sources are disabled in the baseline and not used for totals.
- One configured cluster per app instance/organization; each replica maintains independent in-memory state.
- Custom workload-label filtering is not indexed; labels present on scan records are not exposed as a browser filter.
- Unsupported producer schemas, malformed records and mismatched evidence are surfaced as diagnostics/partial states rather than invented clean results. Duplicate WCS objects that cannot be tied to one summary are withheld.
- Evidence detail depends on WCS availability, generation/scan-time matching and the sanitizer; raw path values and commands are intentionally never exposed.

## Development and verification

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for repository layout, prerequisites, generators and local setup. Common checks:

```bash
# Backend
go test ./pkg/...
go vet ./pkg/...

# Frontend
npm ci
npm run typecheck
npm run lint
npm run test:ci
npm run build

# End-to-end (after building dist)
npm run e2e
```

The repository includes unit/fixture tests for domain counting/fix/CVSS/normalization, vulnerability/compliance query projections, filters/sorting/pagination, authorization/profile validation, mounted-kubeconfig security, bounded decoding, metadata pagination/410/loop handling, clean-pass reuse, failed GET retry, required-source denial/stale expiry, revision conflicts, sanitized evidence and API error contracts. Frontend Jest coverage includes navigation, breadcrumbs, filtering, sorting, pagination, sync progress, detail pages and evidence states.

Current implementation snapshot: plugin **1.0.27**, Go tests passing across all packages, frontend Jest suite passing (45 tests), Grafana 13.2.0 live verification with mounted-kubeconfig and Kubescape Storage v0.0.451. The Docker Compose sandbox was verified end-to-end with a fresh k3s 1.31.1 cluster: Kubescape scans produced 844 unique advisories / 1484 image findings across 4 workloads, 140+ failed compliance evaluations with all evidence records ready, and both plugin domains reached state `ready`.
