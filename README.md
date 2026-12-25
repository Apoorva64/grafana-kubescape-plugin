# Kubescape Security for Grafana

`apoorva64-kubescape-app` is a self-hosted Grafana app plugin with a Go backend and React pages. It presents **Vulnerabilities**, **Compliance** and deployment status from read-only Kubescape Storage manifests served by the Kubernetes aggregated API (`spdx.softwarecomposition.kubescape.io/v1beta1`). All user-facing reads come from immutable in-memory snapshots reconciled in the background; navigation, filtering, expansion and detail requests never call Kubernetes.

The implementation contract is [`docs/SPEC.md`](docs/SPEC.md) Revision 3.0 and [`docs/kubescape-security.openapi.yaml`](docs/kubescape-security.openapi.yaml). One Grafana app instance, organization and deployment profile represents one cluster. No database, Redis, Prometheus, external SaaS account or extra application service is required.

## Highlights

- **Overview** — default page combining vulnerability statistics (advisory/finding/workload totals, severity/fix charts, coverage) and compliance statistics (observed score, failed evaluations, evidence completeness) with shared namespace/kind scope.
- **Vulnerabilities** — a separate page for advisory/workload/image/namespace/diagnostics tables with dedicated drill-down detail pages and inverse views: unique advisories, package variants, distinct image findings, container exposures, affected images/workloads, six severities (`Critical`, `High`, `Medium`, `Low`, `Negligible`, `Unknown`), CVSS display rules, fix availability, nullable per-exposure relevance, coverage and diagnostics.
- **Compliance** — the pinned 11-framework / 295-control catalog, equal-weight per-control observed score, fully-passed controls, failed evaluations by severity, failed resources, evidence states, sanitized WCS rule-path evidence with reviewed catalog guidance, and dedicated control/resource/evaluation detail pages with inverse evaluation links. `upstreamComplianceScore` is always `null`.
- **Server-side authorization** — Grafana identity is checked against the provisioned deployment profile before any projection. Namespaces are intersected (`ceiling ∩ grant ∩ requested`), cluster scope and operator actions require explicit grants, and hidden records do not affect totals, filter choices, warnings or revision tokens.
- **Bounded reconciliation** — metadata LIST polling, per-object UID/resourceVersion comparison, detail GETs only for new/changed/referenced objects, shared token-bucket rate limit, bounded workers and concurrency, size/time limits and retry/410/429 handling.
- **Truthful states** — `ready`, `partial`, `empty`, `stale`, `initializing`, `sync_unavailable`, `source_access_denied` and `invalid_config` are distinct. Null measured counts are never rendered as zero, and old scans are separated from collector freshness.
- **Revision protocol** — opaque content tokens scoped to authorization, inventory filters and schema rules; mismatches return `409 revision_changed` without row data.
- **Sanitized output** — raw reports, credentials, kubeconfigs, `fixPathValue`, `fixCommand`, unsanitized paths and unreviewed text never reach the browser, logs or metrics.

## Development

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for repository layout, prerequisites, build/test commands, generators and end-to-end test instructions.

## Install and configure in Grafana

Install the signed plugin in Grafana, then:

1. Configure the deployment profile in Grafana plugin `jsonData.profile` (see `provisioning/plugins/apps.yaml` for the in-cluster service account example). A deployment-owned YAML profile mounted at `/etc/apoorva64-kubescape-app/profile.yaml` or specified explicitly with `KUBESCAPE_SECURITY_PROFILE` is still supported as a fallback override.
2. Provide the read-only Kubernetes identity. In-cluster mode uses the Grafana pod service account; mounted mode uses the configured kubeconfig mount and context.
3. Provision or enable the app for the trusted Grafana organization (`provisioning/plugins/apps.yaml` is included).

### Install from ZIP

Build a self-contained plugin ZIP from a checkout:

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

The archive contains a single top-level directory named `apoorva64-kubescape-app` with `plugin.json`, `module.js`, the frontend chunks/assets, `gpx_backend`, and `gpx_backend_linux_amd64` at the plugin root (never nested under `dist/`). If the Grafana host uses another OS/architecture, build and name the platform-suffixed backend binary for that target.

Install on a standalone Grafana host:

```bash
PLUGINS_DIR="${GRAFANA_PLUGINS_DIR:-/var/lib/grafana/plugins}"
sudo rm -rf "${PLUGINS_DIR}/apoorva64-kubescape-app"
sudo unzip -q apoorva64-kubescape-app-1.0.19.zip -d "${PLUGINS_DIR}"
sudo chown -R grafana:grafana "${PLUGINS_DIR}/apoorva64-kubescape-app"
sudo chmod +x "${PLUGINS_DIR}/apoorva64-kubescape-app"/gpx_backend*
sudo systemctl restart grafana-server
```

For Grafana Docker images and Helm deployments, use Grafana’s built-in `GF_PLUGINS_PREINSTALL` instead of manually extracting the ZIP into a volume.

Notes:

- Unsigned local builds require `GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS=apoorva64-kubescape-app` on isolated development instances. Sign the package with `npm run sign` for shared/production deployment.
- After restarting, verify **Administration → Plugins → Kubescape Security** is enabled and configure the profile in provisioning `jsonData.profile` (see `provisioning/plugins/apps.yaml`). Then check `/plugins/apoorva64-kubescape-app` or backend health.
- The plugin directory name must match the plugin ID `apoorva64-kubescape-app`.

### Install from a GitHub Release in Docker

Grafana Docker images support installing a custom plugin at startup with
`GF_PLUGINS_PREINSTALL` using the format:

```text
<plugin ID>@<plugin version>@<plugin ZIP URL>
```

Example:

```bash
docker run -d --name grafana -p 3000:3000 \
  -e "GF_PLUGINS_PREINSTALL=apoorva64-kubescape-app@1.0.19@https://github.com/Apoorva64/grafana-kubescape-plugin/releases/download/v1.0.19/apoorva64-kubescape-app-1.0.19.zip" \
  -e "GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS=apoorva64-kubescape-app" \
  -v grafana-data:/var/lib/grafana \
  grafana/grafana:13.2.0
```

The plugin ZIP is downloaded and installed into `/var/lib/grafana/plugins`, so
keep `/var/lib/grafana` persistent across container restarts. If your release is
Grafana-signed, omit `GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS`. For an
air-gapped environment, host the ZIP on an internal HTTP server and replace the
URL in `GF_PLUGINS_PREINSTALL`.

### Install from a GitHub Release with Helm

The release workflow publishes a versioned ZIP asset named
`apoorva64-kubescape-app-<version>.zip` on each `v*` GitHub release. For example:

```text
https://github.com/Apoorva64/grafana-kubescape-plugin/releases/download/v1.0.19/apoorva64-kubescape-app-1.0.19.zip
```

The Grafana Helm chart supports installing plugins through its `plugins` list,
including custom ZIP URLs. The following example runs Grafana in the
`observability` namespace with an in-cluster read-only service account. Adjust
the namespace, profile, and version for your deployment.

1. Create the namespace:

```bash
kubectl create namespace observability
```

The Helm chart creates the ServiceAccount and RBAC binding in the release
namespace. Grant Storage permissions through the chart's
`rbac.extraClusterRoleRules` value included in step 3. This avoids a separate
ClusterRoleBinding with a hardcoded ServiceAccount namespace. For non-Helm
deployments, use `deploy/rbac.yaml` instead.

2. Provision the plugin profile from `provisioning/plugins/apps.yaml` (edit
`kubeContextNamespace`, `namespaceCeiling`, and bindings first if your Grafana
namespace differs):

```bash
kubectl create configmap kubescape-plugin-provisioning -n observability \
  --from-file=apps.yaml=provisioning/plugins/apps.yaml \
  --dry-run=client -o yaml | kubectl apply -f -
kubectl label configmap kubescape-plugin-provisioning -n observability \
  grafana_plugin=1 --overwrite
```

(`kubeContextNamespace` in the profile is `default` for self-hosted Grafana; this is
Grafana's plugin context namespace, not the Kubernetes namespace of the pod.
Change it only if your Grafana reports a different plugin context namespace.)

3. Create a Helm values file, for example `values-kubescape.yaml`:

```yaml
serviceAccount:
  create: true
  # Optional; defaults to the Helm release fullname. The chart RBAC binding
  # automatically targets this chart-managed ServiceAccount.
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
    # Required for sanitized evidence collection (the default profile mode);
    # remove this rule if the profile explicitly sets evidenceMode: disabled.
    - apiGroups: ["spdx.softwarecomposition.kubescape.io"]
      resources:
        - workloadconfigurationscans
      verbs: ["get", "list"]

plugins:
  # Format: <plugin ID>@<plugin version>@<plugin ZIP URL>
  - apoorva64-kubescape-app@1.0.19@https://github.com/Apoorva64/grafana-kubescape-plugin/releases/download/v1.0.19/apoorva64-kubescape-app-1.0.19.zip

env:
  # Remove this line if you install a Grafana-signed release.
  GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS: apoorva64-kubescape-app

sidecar:
  plugins:
    enabled: true
    label: grafana_plugin
    labelValue: "1"
    resource: configmap
```

4. Install or upgrade Grafana with Helm:

```bash
helm repo add grafana-community https://grafana-community.github.io/helm-charts/
helm repo update
helm upgrade --install grafana grafana-community/grafana \
  --namespace observability \
  --create-namespace \
  -f values-kubescape.yaml
```

5. Verify Grafana downloaded and installed the plugin:

```bash
kubectl logs -n observability deploy/grafana -c grafana | grep -i kubescape
kubectl exec -n observability deploy/grafana -- ls /var/lib/grafana/plugins/apoorva64-kubescape-app
```

Then open **Administration → Plugins → Kubescape Security** or the configured
`/a/apoorva64-kubescape-app/overview` route.

Notes:

- The chart’s `plugins` list translates to Grafana’s preinstall mechanism
  during chart startup (using `GF_PLUGINS_PREINSTALL_SYNC` in recent chart
  versions). If your chart version requires it explicitly, set
  `env.GF_PLUGINS_PREINSTALL` or `env.GF_PLUGINS_PREINSTALL_SYNC` to
  `apoorva64-kubescape-app@1.0.19@<ZIP URL>` instead of using `plugins:`.
- The plugin ZIP is installed into `/var/lib/grafana/plugins`; ensure the
  chart’s persistence/volume configuration keeps that directory persistent.
- The current release workflow produces unsigned artifacts unless signing is
  enabled; use `GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS` only for trusted
  self-hosted deployments or install a properly signed release.
- In-cluster mode needs no kubeconfig. For mounted-kubeconfig mode, add a Secret
  volume and set `connectionMode: mounted-kubeconfig` and `credential` in the
  profile ConfigMap instead of the in-cluster example.
- `serviceAccount.create: true` makes Helm create and use the ServiceAccount
  named by `serviceAccount.name` (or the release fullname when omitted).
  `rbac.create: true` plus `rbac.extraClusterRoleRules` puts the read-only
  Storage rules on the chart's ClusterRole and binds it to that same
  chart-created ServiceAccount in the release namespace. Keep
  `automountServiceAccountToken: true` so the plugin can use the in-cluster
  projected token. Do not set `rbac.namespaced: true` for cluster-wide Storage
  reads.
- The `sidecar.plugins` sidecar watches the labeled ConfigMap and reloads
  `apps.yaml` dynamically. This avoids needing to restart Grafana after plugin
  provisioning changes. For a static mount instead, ensure the plugin is
  installed before Grafana starts.
- The plugin backend only sees the service-account token and CA files; Grafana
  filters general environment variables for backend subprocesses, so in-cluster
  mode falls back to `https://kubernetes.default.svc:443` when
  `KUBERNETES_SERVICE_HOST`/`KUBERNETES_SERVICE_PORT` are absent.
- Install the Grafana Community chart (`grafana-community/grafana`, currently
  15.x with Grafana 13.4.1). The deprecated `grafana/grafana` chart defaults to
  Grafana 12.x, which is below the plugin's minimum 13.2.0 dependency.

The page routes are:
   - `/a/apoorva64-kubescape-app/overview` (default; vulnerability and compliance statistics)
   - `/a/apoorva64-kubescape-app/vulnerabilities` (statistics plus CVEs/Workloads/Images/Namespaces/Diagnostics tables)
   - `/a/apoorva64-kubescape-app/vulnerabilities/cves/{id}` (dedicated CVE details with Packages, Images, Workloads and Namespaces inverse views)
   - `/a/apoorva64-kubescape-app/vulnerabilities/packages/{id}` (dedicated package details with CVEs, Images, Workloads, Findings and Exposures)
   - `/a/apoorva64-kubescape-app/vulnerabilities/images/{id}` (dedicated image details with CVEs, Workloads, Findings, Exposures and Namespaces)
   - `/a/apoorva64-kubescape-app/vulnerabilities/workloads/{id}` (dedicated workload details with Containers, Images, CVEs, Findings and Exposures)
   - `/a/apoorva64-kubescape-app/vulnerabilities/namespaces/{name}` (dedicated namespace details with CVEs, Workloads, Images and Diagnostics)
   - `/a/apoorva64-kubescape-app/vulnerabilities/diagnostics/{id}` (dedicated diagnostic record view)
   - `/a/apoorva64-kubescape-app/compliance` (statistics, framework cards and Controls/Resources/Evaluations tables)
   - `/a/apoorva64-kubescape-app/compliance/controls/{id}` (dedicated control details with an inverse Evaluations view)
   - `/a/apoorva64-kubescape-app/compliance/resources/{id}` (dedicated resource details with related targets and an inverse Evaluations view)
   - `/a/apoorva64-kubescape-app/compliance/evaluations/{id}` (dedicated evaluation details with sanitized evidence records)
   - `/a/apoorva64-kubescape-app/compliance/namespaces/{name}` (dedicated compliance namespace view with Controls, Resources and Evaluations tabs)
   - `/plugins/apoorva64-kubescape-app` (configuration)

Configuration `jsonData` accepts an optional plain-text `clusterName` (up to 80 characters) and a `profile` object validated with the same strict policy schema as `deploy/profile.example.yaml`. Profile fields may also be supplied directly alongside `clusterName`. Unknown settings, kubeconfig uploads, executable credential plugins and invalid policy values are rejected. Saving the Configuration page preserves existing profile settings.

## Deployment profile

Profiles can be stored in Grafana plugin `jsonData.profile` (recommended; see `provisioning/plugins/apps.yaml`) or in a deployment-owned file. [`deploy/profile.example.yaml`](deploy/profile.example.yaml) and [`deploy/profile.in-cluster.yaml`](deploy/profile.in-cluster.yaml) document complete validated examples. Unknown keys fail closed; invalid limits/bindings fail startup with a sanitized configuration error.

| Field | Behavior |
|---|---|
| `profileId`, `clusterId`, `appId` | Required stable IDs. `appId` must be `apoorva64-kubescape-app`. |
| `kubeContextNamespace` | Exact trusted Grafana context namespace. Mismatch denies all resource requests. |
| `connectionMode` | `in-cluster` or `mounted-kubeconfig` (production). `dev-local` is compiled out unless built with `-tags devlocal` in an isolated development build. |
| `kubescapeNamespace` | Default `kubescape`; used for report namespace fallback, not as a target namespace grant. |
| `displayName` | Friendly label overrideable at runtime via Grafana `clusterName`; changing it does not change resource identities. |
| `policyGeneration` | Changes on authorization changes; participates in scoped revisions and worker reload detection. |
| `namespaceCeiling` | Explicit nonempty maximum namespace set, or `["*"]` (sole entry) for all namespaces visible to the read-only Kubernetes identity. |
| `bindings` | Required `Admin` role plus optional explicit `Editor`/`Viewer` roles. Each binding lists exact namespaces inside the ceiling or `["*"]` (sole entry) for all namespaces allowed by the ceiling, plus `clusterScoped`, `unrestricted`, and `operate`. `operate` requires `unrestricted: true`. No implicit inheritance or group parsing. |
| `evidenceMode` | `sanitized` (default, reads WCS evidence) or `disabled` (summary counts and catalog guidance only). |
| `credential` | Only for mounted mode: absolute `kubeconfigPath`, explicit `context`, absolute `allowedRoot`. Paths are validated without breaking projected secret rotation symlinks. Exec/auth plugins, basic auth, impersonation, proxies, insecure TLS, HTTP (outside loopback dev-local), missing CA and file references outside the mount are rejected. |
| `sync` | Source intervals, discovery/revalidation, stale-serving horizon, old-scan threshold, pass budgets and sync cooldown. Values are range-validated. |
| `limits` | Shared rate/burst, workers, page/object/decode/response/request bounds and query admission limits. For large clusters raise `requestsPerSecond` (up to 100), `burst` (up to 200), `getWorkers` (up to 16), and `heavyGetWorkers` (up to 8); decode reservations use the response Content-Length when available. |

The profile is file-watched (15 s) by the backend. If the file changes, a new runtime/syncer/store is constructed and the old worker is drained; if the new profile is invalid or unavailable, reads fail closed (`invalid_config`). Grafana settings changes also create a fresh instance boundary, so no old cluster data is presented under a new profile.

## Kubernetes permissions

Use a dedicated read-only service account for the Grafana pod (or mounted credential). [`deploy/rbac.yaml`](deploy/rbac.yaml) grants `get` and `list` only on:

- `vulnerabilitymanifestsummaries`
- `vulnerabilitymanifests`
- `workloadconfigurationscansummaries`
- `workloadconfigurationscans` (only when `evidenceMode: sanitized`)

No `watch`, mutation verbs, pods, secrets, nodes, token issuance or `operatorcommands` are requested. Optional VS/CSS sources are disabled in the baseline and excluded from reconciliation. For a restricted deployment, use namespaced roles/list requests and ensure report traversal follows the deployment policy.

## Scoring and data definitions

### Vulnerabilities

- Counting units follow SPEC §7: `uniqueAdvisories ≤ packageVariants ≤ imageFindings ≤ exposures`, with affected images/workloads derived after authorization and filters.
- Severity uses all six buckets. Unrecognized provider values become `Unknown` with diagnostics; conflicting severities keep the highest recognized value and flag conflict. CVSS reads finite `metrics.baseScore` in `[0,10]` (0 is valid), highest visible value wins with version/source tie-breaking; `epss` and `exploitable` are always `null`.
- Fix availability normalizes `fixed`, `not-fixed`/`wont-fix`, version lists and contradictions; fixed versions are not sorted into a prescribed upgrade order.
- Relevant reports never add findings to the full image set. `inUse` is per-exposure and null when applicability is unproven.
- Coverage is over distinct authorized container observations from VMS: `analyzed / observed` with pending, unsupported, failed and unresolved buckets. Null coverage is distinct from zero. Orphan reports are excluded from active totals and shown only to explicit unrestricted operators.

### Compliance

- Evaluations come from WCSS controls. A current evaluation is selected per resource+control; failed rules do not multiply evaluation counts.
- `observedScore = mean(100 × passed / (passed + failed))` over evaluated controls, averaged equally per control and rounded once at output. It is not weighted by resource count or `scoreFactor`.
- `All observed controls` uses observed control IDs and `scoreSource=observed-controls`; a selected framework uses catalog membership and `scoreSource=catalog-reconstructed`.
- `upstreamComplianceScore` is always `null` because the baseline lacks sufficiently scoped upstream framework-run proof. Tests document the difference between observed and upstream arithmetic.
- Catalog revision is pinned at `87c3605d0c85901a734eb5ae43152c85bcaf4ecb`; the union contains 295 controls while `allcontrols` contains 294 (`C-0327` is in `agent-runtime-hardening` only).
- WCS evidence joins trusted target identity and scan generation. Unsafe `fixPathValue`/`fixCommand` and unsanitized paths are discarded; evidence states are `ready`, `pending`, `withheld`, `unavailable` or `disabled`, and failed-evaluation counts by state sum to failed evaluations.

## Freshness, states, limits and consistency

- `meta.revision` is an opaque deterministic content token scoped to domain, cluster ID, authorization projection, namespace/kind selectors, schema rules and catalog. It ignores clocks, retry counters, sort/search/status filters and hidden records. Requests carrying a stale token for the same scope receive `409 revision_changed` with no row data.
- `meta.generatedAt` is request time; `lastSyncAt` only advances after complete required inventories and primary payloads; `lastScanAt`/`oldestScanAt`/`unknownScanTimes`/`scanAge` come from visible producer scan timestamps.
- State decisions: required source denial returns `503 source_access_denied` and withdraws views; no initial publication returns `503 initializing` with `Retry-After`; complete empty inventory returns `empty` with null totals; visible gaps/failed/unresolved/unsupported records or missing optional evidence produce `partial`; required-inventory failure serves last-good data as `stale` until `staleServeSeconds` (default 30 min), then `503 sync_unavailable`.
- Default bounds: 10 req/s burst 20, 4 GET workers (2 large, 1 enrichment), LIST page 200, 20,000 objects/source, 16 MiB list page, 32 MiB object, 128 MiB concurrent decode, 5/15/30 s request deadlines, 50 default rows (max 200), response cap 2 MiB, request target cap 8 KiB, sync body cap 1 KiB, 16 concurrent queries + 32 waiters, 60 s sync cooldown with one active + one coalesced follow-up.
- A clean verified no-change pass performs zero detail GETs. A changed summary that introduces a new reference schedules the referenced report even if its metadata version is unchanged.

## Resource API

Base path under Grafana: `/api/plugins/apoorva64-kubescape-app/resources/v1`. Responses use `Cache-Control: no-store` and `application/json`. The complete wire contract is in `docs/kubescape-security.openapi.yaml`.

- Vulnerability routes under `/vulnerabilities` (`summary`, `ranking`, `cves`, `cves/{id}`, child `packages`/`images`/`workloads`, `images`, `workloads`, `workloads/{id}/containers`, `findings`, `exposures`, `namespaces`, `diagnostics`)
- Compliance routes under `/compliance` (`summary`, `frameworks`, `controls`, `resources`, `evaluations`, `evaluations/{id}/evidence`)
- Authorized selectors: `GET /filters?domain=...&field=...`
- Operator-only (requires explicit operate/unrestricted binding): `GET /status`, `GET /sync`, `POST /sync` with `{}` body (returns raw `Status`/`SyncStatus`/`SyncAccepted`; 202 accepted, 429 with `Retry-After` when cooled down).

Errors use `{"error":{"code","message","requestId"}}` with stable HTTP mappings (`400 invalid_request/invalid_filter`, `401 unauthenticated`, `403 forbidden`, `404 not_found`, `405 method_not_allowed`, `409 revision_changed`, `413 request_too_large`, `414 uri_too_long`, `422 response_too_large`, `429 rate_limited`, `500 internal_error`, `503 initializing/sync_unavailable/source_access_denied/invalid_config`, `504 query_timeout`). Raw query values, upstream bodies and stack traces are never echoed.

## Metrics and operations

The backend registers Prometheus metrics under the `kubescape_plugin_` prefix through the SDK collector path: `sync_total`, `sync_duration_seconds`, `sync_last_success_timestamp_seconds`, `sync_objects_total`, `sync_pending_objects`, `kubernetes_requests_total`, `kubernetes_request_duration_seconds`, `kubernetes_decoded_bytes_total`, `limiter_wait_seconds`, `kubernetes_throttled_total`, `cache_entries`, `cache_lookups_total`, `snapshot_build_duration_seconds`, `snapshot_publications_total`, `snapshot_content_age_seconds`, `inventory_age_seconds`, `query_duration_seconds`, `query_response_bytes`, `query_errors_total`, `authz_denied_total`, `rejected_objects_total`, `revision_conflicts_total`. Labels are bounded route/resource/domain/result values; no CVE IDs, namespaces, users, object names, URLs, digests or revision tokens are labels.

Audit logs record fixed configuration/sync/authorization event names and outcomes without raw parameters; application logs never include kubeconfig data, tokens, raw report bodies or CVE descriptions. Protect `/metrics` and Grafana logs as operational data.

## Showing backend logs and diagnosing 503 errors

Plugin backend logs are emitted through Grafana's backend logger with the
`plugin.apoorva64-kubescape-app` logger name.

Docker:

```bash
docker logs -f <grafana-container> 2>&1 | grep -E 'apoorva64-kubescape-app|kubescape'
```

Kubernetes / Helm:

```bash
kubectl logs -n observability deploy/grafana -c grafana -f \
  | grep -E 'apoorva64-kubescape-app|kubescape'
```

Useful diagnostics for a `503` response:

```bash
# Plugin backend health (no operator permission required)
curl -sS -u admin:admin \
  http://localhost:3000/api/plugins/apoorva64-kubescape-app/health

# Operator-only operational status: source reachability, pending work, warnings
curl -sS -u admin:admin \
  http://localhost:3000/api/plugins/apoorva64-kubescape-app/resources/v1/status

# Operator-only sync status
curl -sS -u admin:admin \
  http://localhost:3000/api/plugins/apoorva64-kubescape-app/resources/v1/sync
```

A `503` error body uses one of these codes:

- `initializing` — the first snapshot is not published yet.
- `sync_unavailable` — no required source inventory is available or it is stale beyond `staleServeSeconds`.
- `source_access_denied` — the Kubernetes service account / credential is denied access to required Storage resources.
- `invalid_config` — the profile is missing or invalid.

Backend logs now include configuration stages/reasons, `authz_denied` entries
with the current Grafana `role`, `contextNamespace`,
`expectedKubeContextNamespace`, and a fixed denial reason, and `query_error`
entries with the response code/reason for 5xx responses. Set
`GF_LOG_LEVEL=debug` if you also need Grafana's SDK/framework debug logs.

## OpenTelemetry tracing

The backend is instrumented with the Grafana plugin SDK's OpenTelemetry tracer.
Enable OTLP tracing in Grafana and enable tracing for this plugin:

```ini
[tracing.opentelemetry.otlp]
address = otel-collector:4317
propagation = w3c

[plugin.apoorva64-kubescape-app]
tracing = true
```

For Helm, put the same sections under `grafana.ini` in values:

```yaml
grafana.ini:
  tracing.opentelemetry.otlp:
    address: otel-collector.observability:4317
    propagation: w3c
  plugin.apoorva64-kubescape-app:
    tracing: true
```

Sampling can be configured in `[tracing.opentelemetry]` with `sampler_type`
and `sampler_param`. Grafana passes the OTLP address and propagation settings
to the backend plugin process at startup (Grafana filters unrelated
environment variables from plugin subprocesses, so configure tracing through
Grafana rather than setting environment variables only on the plugin).

Instrumented spans cover:

- Plugin initialization, runtime construction, profile reload and health checks.
- Resource API requests, authorization outcomes, query execution and query
  snapshot preparation.
- Sync passes, discovery, source inventory/list, object fetch and snapshot
  publication.
- Kubernetes Storage requests (discovery, list, get and HTTP transport), with
  W3C `traceparent` propagation on outbound requests.

Span attributes use bounded route, source, domain, result/error code and count
values only; raw URLs, namespaces, CVE/resource IDs, query values, tokens and
object contents are not attached.

## Runbook

| Symptom | First check | Safe action |
|---|---|---|
| App stays initializing | Discovery and primary LIST RBAC; backend logs; worker pending gauges | Verify profile namespace/credentials and wait for first pass. Do not repeatedly force sync. |
| Health says storage unreachable/denied | Read-only credential mount or service account, CA validity, group discovery | Fix RBAC/credential rotation; leave profile fail-closed. |
| No CVEs despite summaries | `vulnerabilitiesRef.all`, digest compatibility, VM GET permission in storage namespace | Inspect Diagnostics (unresolved reasons). Do not enable tag-only joins. |
| Compliance controls score but paths missing | `evidenceMode`, WCS RBAC, scan-time generation match, path sanitizer rejections | Keep redaction; review WCS availability/generation. Catalog guidance still appears. |
| Empty view after storage restart | VMS/WCSS source records, coverage denominator, source inventory age | Wait for producer scans; the app cannot reconstruct lost storage data. |
| Counts differ across replicas | Scoped revision and namespace/kind filters | Refresh bootstrap; use session affinity if replicas have different in-memory snapshots. |
| Unexpected stale state | Required source inventory errors/timeouts, last-success timestamps, staleServeSeconds | Restore API access before the stale horizon; after expiry the API returns 503 until recovery. |
| Sync now rate limited (429) | Cooldown (60 s) and active queue | Wait Retry-After; one follow-up is coalesced automatically. |

### Rollback and upgrade

There is no persistent store to migrate. On regression, disable the app route/plugin, restore the previous signed plugin package and compatible profile/catalog pair, and let memory rebuild. Do not restore arbitrary kubeconfig paths or legacy settings as a rollback shortcut. Rotate credentials through the deployment mechanism (projected volume/in-cluster token); invalid policy fails closed until repaired.

## Known limitations

- No history, trends, first-seen dates, EPSS, observed exploitation or risk scoring beyond the documented severity/CVSS display rules.
- No live workload/pod/namespace inventory, registry inventory, SBOM browser or scan triggering; only scan records observed in Storage appear.
- Optional VS/CSS diagnostics are disabled in the baseline profile and not used for totals.
- One configured cluster per app instance/organization; each replica maintains independent in-memory state.
- Unsupported producer schemas and malformed/mismatched evidence are surfaced as diagnostics/partial states rather than invented clean results.
- Duplicate WCS objects for the same target with identical generation metadata are withheld rather than guessed.

## Verification

The repository includes unit and fixture tests covering the required matrix areas: domain counting/fix/CVSS/normalization, vulnerability and compliance projection/filter/sort/pagination/revision, authorization and profile rejection, mounted kubeconfig security, bounded Storage decoding (truncation/partial/oversized), metadata pagination/410/loop handling, clean-pass zero detail GETs, failed GET retry, required-source denial/stale expiry, revision conflicts, sanitized evidence and API error contracts. Use the standard commands in [`CONTRIBUTING.md`](CONTRIBUTING.md) for local verification.

A live check was also run against Grafana 13.2.0 with the plugin loaded as an unsigned local build, Kubernetes 1.31.1, and Kubescape Storage v0.0.451 using `mounted-kubeconfig`. Confirmed: plugin discovery/registration, `/v1/status` health/connectivity (bounded discovery), vulnerability and compliance summaries with catalog revision `87c3605d0c85901a734eb5ae43152c85bcaf4ecb`, every `/v1` list/detail/operator route returning contract-shaped JSON or documented nullable fields, server-side severity filtering, dedicated vulnerability and compliance detail pages with inverse views, accessible chart text tables, and no external network requests from report rendering. Live deployment results should always be recorded with the actual Grafana/Storage/cluster versions used.
