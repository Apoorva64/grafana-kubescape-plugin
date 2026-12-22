# Kubescape Security for Grafana

`kubescape-security-app` is a self-hosted Grafana app plugin with a Go backend and React pages. It presents **Vulnerabilities**, **Compliance** and deployment status from read-only Kubescape Storage manifests served by the Kubernetes aggregated API (`spdx.softwarecomposition.kubescape.io/v1beta1`). All user-facing reads come from immutable in-memory snapshots reconciled in the background; navigation, filtering, expansion and detail requests never call Kubernetes.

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

## Repository layout

| Path | Purpose |
|---|---|
| `pkg/kubescape` | Read-only Storage client, discovery, typed/streaming decoders, bounded HTTP, error classification, secure kubeconfig handling |
| `pkg/kubescape/storagev1beta1` | Generated base types from the pinned Storage v0.0.451 OpenAPI/CRD schema (`schema.json` + `types.gen.go`) |
| `pkg/domain` | Identities, normalization, fix/CVSS/severity rules, vulnerability resolution, compliance projections and scoring |
| `pkg/catalog` | Embedded deterministic framework catalog generated from regolibrary commit `87c3605d0c85901a734eb5ae43152c85bcaf4ecb` |
| `pkg/policy` | Deployment profile validation, immutable scopes, action/namespace/cluster checks |
| `pkg/syncer` | Background scheduling, writer-owned object cache, dependency planning, evidence enrichment and publication |
| `pkg/store` | Atomic immutable snapshot and operational status publication |
| `pkg/query` | Authorized projection, filters, grouping, sorting, pagination, revisions, summaries and detail models |
| `pkg/api` | OpenAPI DTOs and `/v1` HTTP handler, validation, error shapes, operator routes |
| `pkg/plugin` | Grafana SDK lifecycle, profile loading/rotation, health, identity extraction, `/v1` adapter |
| `pkg/telemetry` | `kubescape_plugin_*` bounded-label Prometheus metrics |
| `src/` | React/TypeScript pages, API client, charts with text equivalents, dedicated detail views and tests |
| `deploy/` | Example deployment profile and minimal read-only RBAC |
| `scripts/` | Deterministic catalog and Storage base-type generators |

## Prerequisites

- Grafana with app backend support. Declared **minimum 13.2.0**, reference **13.4.1**.
- Go 1.27.x (module uses `grafana-plugin-sdk-go v0.303.3`).
- Node 26.4.0 and npm with the checked-in lockfile (frontend development).
- Kubernetes cluster with the Kubescape operator/storage installed and scan data present. The adapter targets Storage **v0.0.451** / JSON schemas as served by discovery.
- A read-only Kubernetes identity for the Grafana backend pod, plus a deployment-owned profile file.

## Build and test

### Backend

```bash
go test ./pkg/...
go test -race ./pkg/...
go vet ./pkg/...
go build -o dist/gpx_backend ./pkg
# Grafana's backend loader resolves the platform-suffixed executable name on Linux/amd64.
cp dist/gpx_backend dist/gpx_backend_linux_amd64
```

`mage -v` is also supported by the scaffold toolchain to build plugin binaries for configured platforms. The base executable declared in `src/plugin.json` is `gpx_backend`; Grafana loads the platform-specific `gpx_backend_<os>_<arch>` binary (for example `gpx_backend_linux_amd64`).

### Frontend

```bash
# Node 26.4.0 in development
npm ci
npm run typecheck
npm run lint
npm run test:ci
npm run build
```

The webpack production build writes the frontend assets into `dist/`.

### Generators (offline, no runtime downloads)

```bash
# Pinned framework/control catalog (writes pkg/catalog/frameworks.json)
node scripts/generate-catalog.mjs --revision 87c3605d0c85901a734eb5ae43152c85bcaf4ecb

# Storage v1beta1 base types from the checked-in schema snapshot
node scripts/generate-storage-types.mjs
# or: go generate ./pkg/kubescape/storagev1beta1
```

Both generators are deterministic for identical input. Do not edit generated files by hand.

## Install in Grafana

1. Build both frontend and backend. The plugin directory must contain `plugin.json`, frontend assets (`module.js` etc.) and the `gpx_backend` executable.
2. Copy/package `dist/` as Grafana plugin ID `kubescape-security-app`:
   - For self-hosted/unsigned development, set `GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS=kubescape-security-app` and use a development Grafana instance.
   - For distribution, sign the plugin through the supported Grafana signing process; do not use unsigned builds in shared production.
3. Mount the deployment profile at the fixed operator path `/etc/kubescape-security-app/profile.yaml` (or set `KUBESCAPE_SECURITY_PROFILE` to another operator-approved absolute path). The path is never read from the browser.
4. Provide the read-only Kubernetes identity. In-cluster mode uses the Grafana pod service account; mounted mode uses the configured kubeconfig mount and context.
5. Provision or enable the app for the trusted Grafana organization (`provisioning/plugins/apps.yaml` is included). If using the repository `docker-compose.yaml`, add bind mounts for the profile at `/etc/kubescape-security-app/profile.yaml` and, for mounted mode, the kubeconfig under its allowed root. The page routes are:
   - `/a/kubescape-security-app/overview` (default; vulnerability and compliance statistics)
   - `/a/kubescape-security-app/vulnerabilities` (statistics plus CVEs/Workloads/Images/Namespaces/Diagnostics tables)
   - `/a/kubescape-security-app/vulnerabilities/cves/{id}` (dedicated CVE details with Packages, Images, Workloads and Namespaces inverse views)
   - `/a/kubescape-security-app/vulnerabilities/images/{id}` (dedicated image details with CVEs, Workloads, Findings, Exposures and Namespaces)
   - `/a/kubescape-security-app/vulnerabilities/workloads/{id}` (dedicated workload details with Containers, Images, CVEs, Findings and Exposures)
   - `/a/kubescape-security-app/vulnerabilities/namespaces/{name}` (dedicated namespace details with CVEs, Workloads, Images and Diagnostics)
   - `/a/kubescape-security-app/vulnerabilities/diagnostics/{id}` (dedicated diagnostic record view)
   - `/a/kubescape-security-app/compliance` (statistics, framework cards and Controls/Resources/Evaluations tables)
   - `/a/kubescape-security-app/compliance/controls/{id}` (dedicated control details with an inverse Evaluations view)
   - `/a/kubescape-security-app/compliance/resources/{id}` (dedicated resource details with related targets and an inverse Evaluations view)
   - `/a/kubescape-security-app/compliance/evaluations/{id}` (dedicated evaluation details with sanitized evidence records)
   - `/plugins/kubescape-security-app` (configuration)

Configuration `jsonData` accepts only `{"clusterName":"..."}` (optional plain-text label up to 80 characters). Legacy connection fields, uploads, paths, executable credentials and unknown settings are rejected.

## Deployment profile

See [`deploy/profile.example.yaml`](deploy/profile.example.yaml) for a complete validated example. Unknown keys fail closed; invalid limits/bindings fail startup with a sanitized configuration error.

| Field | Behavior |
|---|---|
| `profileId`, `clusterId`, `appId` | Required stable IDs. `appId` must be `kubescape-security-app`. |
| `grafanaNamespace` | Exact trusted Grafana context namespace. Mismatch denies all resource requests. |
| `connectionMode` | `in-cluster` or `mounted-kubeconfig` (production). `dev-local` is compiled out unless built with `-tags devlocal` in an isolated development build. |
| `kubescapeNamespace` | Default `kubescape`; used for report namespace fallback, not as a target namespace grant. |
| `displayName` | Friendly label overrideable at runtime via Grafana `clusterName`; changing it does not change resource identities. |
| `policyGeneration` | Changes on authorization changes; participates in scoped revisions and worker reload detection. |
| `namespaceCeiling` | Explicit nonempty maximum namespace set. |
| `bindings` | Required `Admin` role plus optional explicit `Editor`/`Viewer` roles. Each binding lists exact namespaces inside the ceiling, `clusterScoped`, `unrestricted`, and `operate`. `operate` requires `unrestricted: true`. No implicit inheritance or group parsing. |
| `evidenceMode` | `sanitized` (default, reads WCS evidence) or `disabled` (summary counts and catalog guidance only). |
| `credential` | Only for mounted mode: absolute `kubeconfigPath`, explicit `context`, absolute `allowedRoot`. Paths are validated without breaking projected secret rotation symlinks. Exec/auth plugins, basic auth, impersonation, proxies, insecure TLS, HTTP (outside loopback dev-local), missing CA and file references outside the mount are rejected. |
| `sync` | Source intervals, discovery/revalidation, stale-serving horizon, old-scan threshold, pass budgets and sync cooldown. Values are range-validated. |
| `limits` | Shared rate/burst, workers, page/object/decode/response/request bounds and query admission limits. |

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
- Default bounds: 10 req/s burst 20, 4 GET workers (2 large, 1 enrichment), LIST page 200, 20,000 objects/source, 16 MiB list page, 32 MiB object, 64 MiB concurrent decode, 5/15/30 s request deadlines, 50 default rows (max 200), response cap 2 MiB, request target cap 8 KiB, sync body cap 1 KiB, 16 concurrent queries + 32 waiters, 60 s sync cooldown with one active + one coalesced follow-up.
- A clean verified no-change pass performs zero detail GETs. A changed summary that introduces a new reference schedules the referenced report even if its metadata version is unchanged.

## Resource API

Base path under Grafana: `/api/plugins/kubescape-security-app/resources/v1`. Responses use `Cache-Control: no-store` and `application/json`. The complete wire contract is in `docs/kubescape-security.openapi.yaml`.

- Vulnerability routes under `/vulnerabilities` (`summary`, `ranking`, `cves`, `cves/{id}`, child `packages`/`images`/`workloads`, `images`, `workloads`, `workloads/{id}/containers`, `findings`, `exposures`, `namespaces`, `diagnostics`)
- Compliance routes under `/compliance` (`summary`, `frameworks`, `controls`, `resources`, `evaluations`, `evaluations/{id}/evidence`)
- Authorized selectors: `GET /filters?domain=...&field=...`
- Operator-only (requires explicit operate/unrestricted binding): `GET /status`, `GET /sync`, `POST /sync` with `{}` body (returns raw `Status`/`SyncStatus`/`SyncAccepted`; 202 accepted, 429 with `Retry-After` when cooled down).

Errors use `{"error":{"code","message","requestId"}}` with stable HTTP mappings (`400 invalid_request/invalid_filter`, `401 unauthenticated`, `403 forbidden`, `404 not_found`, `405 method_not_allowed`, `409 revision_changed`, `413 request_too_large`, `414 uri_too_long`, `422 response_too_large`, `429 rate_limited`, `500 internal_error`, `503 initializing/sync_unavailable/source_access_denied/invalid_config`, `504 query_timeout`). Raw query values, upstream bodies and stack traces are never echoed.

## Metrics and operations

The backend registers Prometheus metrics under the `kubescape_plugin_` prefix through the SDK collector path: `sync_total`, `sync_duration_seconds`, `sync_last_success_timestamp_seconds`, `sync_objects_total`, `sync_pending_objects`, `kubernetes_requests_total`, `kubernetes_request_duration_seconds`, `kubernetes_decoded_bytes_total`, `limiter_wait_seconds`, `kubernetes_throttled_total`, `cache_entries`, `cache_lookups_total`, `snapshot_build_duration_seconds`, `snapshot_publications_total`, `snapshot_content_age_seconds`, `inventory_age_seconds`, `query_duration_seconds`, `query_response_bytes`, `query_errors_total`, `authz_denied_total`, `rejected_objects_total`, `revision_conflicts_total`. Labels are bounded route/resource/domain/result values; no CVE IDs, namespaces, users, object names, URLs, digests or revision tokens are labels.

Audit logs record fixed configuration/sync/authorization event names and outcomes without raw parameters; application logs never include kubeconfig data, tokens, raw report bodies or CVE descriptions. Protect `/metrics` and Grafana logs as operational data.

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

The repository includes unit and fixture tests covering the required matrix areas: domain counting/fix/CVSS/normalization, vulnerability and compliance projection/filter/sort/pagination/revision, authorization and profile rejection, mounted kubeconfig security, bounded Storage decoding (truncation/partial/oversized), metadata pagination/410/loop handling, clean-pass zero detail GETs, failed GET retry, required-source denial/stale expiry, revision conflicts, sanitized evidence and API error contracts. Use the standard commands in **Build and test** for local verification.

A live check was also run against Grafana 13.2.0 with the plugin loaded as an unsigned local build, Kubernetes 1.31.1, and Kubescape Storage v0.0.451 using `mounted-kubeconfig`. Confirmed: plugin discovery/registration, `/v1/status` health/connectivity (bounded discovery), vulnerability and compliance summaries with catalog revision `87c3605d0c85901a734eb5ae43152c85bcaf4ecb`, every `/v1` list/detail/operator route returning contract-shaped JSON or documented nullable fields, server-side severity filtering, dedicated vulnerability and compliance detail pages with inverse views, accessible chart text tables, and no external network requests from report rendering. Live deployment results should always be recorded with the actual Grafana/Storage/cluster versions used.
