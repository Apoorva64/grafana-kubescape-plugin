# Kubescape Security for Grafana — Implementation Specification

This document describes the behavior **as implemented** in `apoorva64-kubescape-app` (current release `1.0.27`). The wire-level JSON contract is maintained in [`kubescape-security.openapi.yaml`](kubescape-security.openapi.yaml). For installation, deployment profiles, RBAC and operator instructions, see the project [`README.md`](../README.md).

The **System** page (`/a/apoorva64-kubescape-app/system`) is an operator-only, read-only operations view for the Kubescape scanner pipeline. It shows live scan-reconciliation progress, scan CronJob schedules with their latest result, recent vulnerability and posture scan Jobs with failure details, runtime/profile facts, sync-domain state and source health. It reads bounded `batch/v1` CronJobs/Jobs in the Kubescape namespace and never reads pods/logs/secrets or triggers scans.

## Screenshots

| Overview | Vulnerabilities |
| --- | --- |
| ![Overview](screenshots/overview.png) | ![Vulnerabilities](screenshots/vulnerabilities.png) |
| **CVE detail** | **Package detail** |
| ![CVE detail](screenshots/cve-detail.png) | ![Package detail](screenshots/package-detail.png) |
| **Compliance** | **Evaluation evidence** |
| ![Compliance](screenshots/compliance.png) | ![Evaluation evidence](screenshots/evaluation-evidence.png) |
| **Workload detail** | **Compliance namespace** |
| ![Workload detail](screenshots/workload-detail.png) | ![Compliance namespace](screenshots/compliance-namespace.png) |
| **System** | |
| ![System](screenshots/system.png) | |

## 1. Scope and non-goals

The plugin is a self-hosted Grafana app with a Go backend and React frontend. It reads Kubescape Storage manifests (`spdx.softwarecomposition.kubescape.io/v1beta1`) and exposes vulnerability and compliance views through `/api/plugins/apoorva64-kubescape-app/resources/v1/*`.

Implemented scope:

- One cluster per Grafana app instance/organization, configured by a deployment profile.
- Background reconciliation into immutable in-memory snapshots. Browser/API queries never call Kubernetes.
- Read-only Storage access through `LIST` and `GET`, plus bounded read-only `get`/`list` of `batch/v1` `cronjobs` and `jobs` in the Kubescape operator namespace for the System tab. No mutations, watches, scan triggering, pod/secret/node reads or operator commands.
- Overview, Vulnerabilities, Compliance and System pages, dedicated drill-down pages, Grafana breadcrumbs, filtering, server-side sorting, pagination, sync progress and operator-gated sync requests. The System page shows replica/runtime facts, live currently running scan-reconciliation progress, sync-domain state and source health from the operator status/sync endpoints.
- Sanitized evidence enrichment from optional `workloadconfigurationscans` (WCS), including catalog guidance, explicit withheld markers and clear evidence states.
- Prometheus metrics under `kubescape_plugin_*` and OpenTelemetry tracing through the Grafana plugin SDK.

Explicit non-goals / current limitations:

- No history, trends, first-seen dates, EPSS, observed exploitation, registry inventory, live workload/pod inventory, SBOM browser or risk scoring beyond documented severity/CVSS display.
- No scan triggering; **Sync now** only asks the plugin backend to reconcile visible Storage records.
- Optional `vulnerabilitysummaries` and `configurationscansummaries` sources are discovered/known but disabled and excluded from totals.
- Each backend replica keeps independent in-memory snapshots and operational state. No shared persistence or cross-replica synchronization exists.
- Custom workload-label filtering is not indexed; labels present on scan records are not exposed as a browser filter.
- Browser UI does not accept kubeconfig uploads or credential edits.

## 2. Runtime architecture

| Component | Responsibility |
| --- | --- |
| `src/module.tsx`, `src/components/App/App.tsx` | Registers the app root/config page, lazy-loads React pages, initializes API session scope and routes. |
| `src/pages/*` | Overview, Vulnerabilities, Compliance, System, dedicated detail pages and compliance namespace view. |
| `src/components/*` | Shared tables, charts with accessible text-table equivalents, scope filters, status banners, pagination, sync progress/request controls, Grafana page-nav/breadcrumbs. |
| `src/api/client.ts` | Grafana `getBackendSrv` client; bounded 20-entry in-memory GET cache, request coalescing, abort handling, session-scope cache invalidation and error normalization. |
| `pkg/plugin` | Grafana SDK lifecycle, profile loading/precedence/reload, health check, identity extraction, `/v1` HTTP dispatch and fail-closed configuration handling. |
| `pkg/policy` | Strict deployment profile schema, defaults/ranges, credential/mount validation and immutable request scope resolution. |
| `pkg/kubescape` | Read-only Storage client, discovery, metadata `LIST`, object `GET`, bounded streaming decoders, rate limiter, decode byte semaphore and sanitized error classification. |
| `pkg/kubescape/storagev1beta1` | Generated Storage v1beta1 base types from the pinned `v0.0.451` schema snapshot. |
| `pkg/catalog` | Embedded deterministic framework catalog generated from regolibrary revision `87c3605d0c85901a734eb5ae43152c85bcaf4ecb`. |
| `pkg/syncer` | Scheduler, writer-owned object cache, inventory diff, VM/WCS dependency planning, change detection, enrichment, snapshot publication, first-sync progress and operator sync trigger. |
| `pkg/domain` | Identity/normalization rules, vulnerability report association, finding/CVSS/fix normalization, compliance evaluation selection, score calculation and evidence sanitization. |
| `pkg/store` | Atomic `atomic.Pointer` publication of vulnerability snapshot, compliance snapshot and operational status. |
| `pkg/query` | Authorization-aware in-memory projections, filtering, sorting, grouping, pagination, previews, summaries, revision tokens, state gates and warnings. |
| `pkg/api` | OpenAPI DTOs, `/v1` routing, query bounds, auth/context checks, operator routes, error envelopes and request IDs. |
| `pkg/telemetry` | Bounded-label Prometheus metrics and safe OpenTelemetry span helpers. |

### 2.1 Instance lifecycle

`NewApp` parses Grafana `JSONData`, requires a validated deployment profile in `jsonData.profile` (or flat profile fields alongside `clusterName`), builds the runtime and starts the background syncer. The runtime owns a Kubernetes REST client, syncer, store, query engine and API handler. Startup fails closed if profile settings are missing or invalid.

`Dispose` swaps out the current runtime, cancels the syncer, waits for workers up to a 5-second disposal timeout and closes idle HTTP connections.

`CheckHealth` performs a bounded Storage discovery request (using `healthTimeoutSeconds`). It reports Storage unreachable, access denied, or healthy (including “No scan records observed” when both published domains contain no records). Health never returns credentials, paths or raw upstream errors.

### 2.2 Profile loading

Profiles are supplied only through Grafana plugin `jsonData`:

1. Recommended: `jsonData.profile` contains the complete profile object.
2. Legacy flat acceptance: profile fields may be supplied directly in `jsonData` alongside `clusterName`, as long as no unknown fields are present.
3. `clusterName` (plain text, max 80 characters) overrides profile `displayName`.

Missing or invalid profile settings fail at startup with a sanitized `configuration error`; requests cannot reach a runtime without a valid profile. There is no `KUBESCAPE_SECURITY_PROFILE` environment variable or mounted profile file support. JSON decoding applies strict defaults, rejects unknown fields/trailing content and validates credential paths, scopes, intervals and limits. Grafana plugin settings changes create a fresh runtime boundary through Grafana's instance manager.

## 3. Deployment profile and security model

### 3.1 Profile schema

| Field | Validation / meaning |
| --- | --- |
| `profileId` | Required stable identifier (`[A-Za-z0-9_-][A-Za-z0-9._~-]*`, max 160). |
| `clusterId` | Required stable cluster identifier. |
| `appId` | Must equal `apoorva64-kubescape-app`. |
| `kubeContextNamespace` | Required valid Kubernetes namespace name; must match Grafana plugin context namespace. `grafanaNamespace` is not accepted. |
| `connectionMode` | `in-cluster` or `mounted-kubeconfig`. `dev-local` is accepted only in builds compiled with `-tags devlocal`; production builds reject it. |
| `kubescapeNamespace` | Default `kubescape`; used as storage/operator namespace fallback for report lookup, not as a namespace grant. |
| `displayName` | Optional label max 80 characters. |
| `policyGeneration` | Required stable generation token (max 160). |
| `namespaceCeiling` | Nonempty list of valid namespaces, or sole `["*"]` for all namespaces visible to the Kubernetes identity. |
| `bindings` | Explicit role bindings; must include `Admin`, optionally `Editor`/`Viewer` (unique roles). Each binding has nonempty `namespaces` (exact names inside the ceiling or sole `["*"]`), `clusterScoped`, `unrestricted`, `operate`. `operate` requires `unrestricted: true`. |
| `evidenceMode` | `sanitized` (default) or `disabled`. |
| `credential` | Required only for `mounted-kubeconfig`/`dev-local`: absolute `kubeconfigPath`, nonempty `context` (max 253), absolute `allowedRoot`. In-cluster mode rejects credential fields. |
| `sync` | Per-source intervals, discovery/revalidation, stale-serve, old-scan threshold, pass budgets, enrichment slice and sync cooldown. Zero values receive defaults; out-of-range values fail validation. |
| `limits` | Rate/burst, workers, page/object/decode/response/request/sync-body bounds, timeouts, query concurrency and waiters. Zero values receive defaults; out-of-range values fail validation. |

Defaults and ranges:

- Sync: VMS `60s`, VM `120s`, WCSS `120s`, WCS `120s` (each 10–3600s); discovery `900s` and revalidation `900s` (60–86400s); stale serve `1800s` (60–86400s); old-scan threshold `86400s` (300–2592000s); initial pass budget `600s` (30–3600s); regular pass budget `180s` (15–1800s); enrichment slice `30s` (5–300s); sync cooldown `60s` (15–3600s).
- Limits: `requestsPerSecond` 0.5–100 (default 10); `burst` 1–200 (20); `getWorkers` 1–16 (4); `heavyGetWorkers` 1–8 (2); `enrichmentWorkers` fixed 1; `listPageSize` 20–500 (200); `maxObjectsPerSource` 100–20000 (20000); `maxListPageBytes` 1–64 MiB (16 MiB); `maxObjectBytes` 1–64 MiB (32 MiB); `maxConcurrentDecodeBytes` 16–256 MiB (128 MiB); `healthTimeoutSeconds` 1–30 (5); `listTimeoutSeconds` 1–60 (15); `getTimeoutSeconds` 1–120 (30); `queryTimeoutSeconds` 1–30 (5); `maxResponseBytes` 64 KiB–16 MiB (2 MiB); `maxRequestTargetBytes` 1024–65536 (8192); `maxSyncBodyBytes` 16–4096 (1024); `queryConcurrency` 1–64 (16); `queryWaiters` 0–256 (32).

### 3.2 Mounted kubeconfig safety

Mounted mode validates `allowedRoot` and `kubeconfigPath` as absolute paths and resolves symlinks so projected Secret rotation links remain usable while symlinks escaping `allowedRoot` are rejected. The resolved kubeconfig must be a regular file no larger than 1 MiB.

The selected context must exist with auth info and cluster. The adapter rejects executable credential plugins, auth providers, basic auth, impersonation, proxy URLs, `insecure-skip-tls-verify`, plain HTTP except loopback in enabled `dev-local` builds, missing CA and file references outside the allowed root. Client cert/key and token-file paths use the same mount checks. The adapter never discovers `KUBECONFIG` or home-directory kubeconfigs.

In-cluster mode reads `/var/run/secrets/kubernetes.io/serviceaccount/token`, CA and namespace via SDK/pod conventions. If Grafana's environment filtering omits `KUBERNETES_SERVICE_HOST`/`KUBERNETES_SERVICE_PORT`, it falls back to `https://kubernetes.default.svc:443`.

### 3.3 Identity, authorization and scope

Every `/v1` request extracts trusted identity from the Grafana SDK context (not headers/query parameters): plugin context namespace, plugin ID, and user login/role. Requests fail closed:

- No authenticated user → `401 unauthenticated`.
- Plugin ID mismatch or Grafana context namespace mismatch with `kubeContextNamespace` → `403 forbidden`.
- Missing/unmatched role binding → `403 forbidden`.
- Requested namespace outside ceiling or binding grant → `403 forbidden`.
- Operator route without role `operate` and `unrestricted` → `403 forbidden`.

Effective scope is `ceiling ∩ binding grant ∩ requested namespaces`. An empty request uses the full authorized set. Wildcard `*` is only accepted as the sole entry in `namespaceCeiling` and/or a binding namespace list. Cluster-scoped data requires `clusterScoped: true`; `unrestricted` broadens data access but does not replace explicit role/namespace checks; `operate` is required for `/status`, `/sync` GET and `/sync` POST.

Audit records use fixed event names (`authz_denied`, `query_error`) with bounded fields: role, plugin ID, context namespace, expected plugin ID/namespace and fixed denial reason. Raw query values, payloads and secrets are not logged.

### 3.4 Data isolation

Snapshots contain normalized internal records; the query engine filters by scope before projecting rows, aggregates, filter choices, warnings, revision hashes and totals. Hidden records do not affect counts, filters, warnings or revisions. Scope gaps and record-count warnings are scoped to the requester; global infrastructure warnings remain visible only where appropriate. Browser responses contain sanitized bounded fields, and no raw upstream bodies are returned.

## 4. Kubernetes Storage contract

Read-only resources (`spdx.softwarecomposition.kubescape.io/v1beta1`, namespaced):

| Source | Purpose | Required | Notes |
| --- | --- | --- | --- |
| `vulnerabilitymanifestsummaries` (VMS) | Vulnerability inventory by workload/container | Yes | Metadata `LIST`, detail `GET`; summaries reference image reports. |
| `vulnerabilitymanifests` (VM) | Full image vulnerability reports | Yes | Background `GET` only when referenced by visible summaries or digest fallback; payload decoded with bounds. |
| `workloadconfigurationscansummaries` (WCSS) | Compliance control evaluations | Yes | Metadata `LIST`, detail `GET`; control outcome/severity map. |
| `workloadconfigurationscans` (WCS) | Optional rule-level configuration evidence | No | Enabled only when `evidenceMode: sanitized`; listed/fetched only for targets with failed evaluations in the allowed scope. |

`vulnerabilitysummaries` and `configurationscansummaries` are recognized in discovery but disabled. Only `get`/`list` verbs are required; no watches or mutations.

Discovery uses `/apis/spdx.softwarecomposition.kubescape.io/v1beta1` and checks resource presence, namespace scope (namespaced vs cluster-scoped) and required verbs. Discovery runs initially and at `discoveryIntervalSeconds`, plus on successful forced passes.

LIST responses use Kubernetes pagination with `limit=listPageSize` and `continue`. Guardrails: continuation token loop detection, at most two restarts on `410 Gone`, `maxObjectsPerSource` cardinality cap, duplicate key conflicts, required UID/resourceVersion/name/namespace checks, list kind check. Object GET validates returned namespace/name/UID/resourceVersion identity, kind and API version. Transient GET errors retry up to 3 attempts with bounded exponential backoff respecting capped `Retry-After`; failed GETs never advance loaded versions and are retried on later passes.

### 4.1 Decoding and normalization bounds

- Streaming JSON decoders retain only selected fields and release raw bytes after decode.
- List page body capped by `maxListPageBytes`; object body by `maxObjectBytes`; concurrent decode memory reserved by `maxConcurrentDecodeBytes` (using response `Content-Length` when smaller).
- Metadata maps bounded; text sanitized for control characters, length limits and unsafe URL schemes.
- VMS/VM/WCSS/WCS schema mismatches set explicit parse issues or invalid flags rather than inventing empty successes.
- The embedded catalog provides framework names/control membership/names/descriptions/remediation/references; catalog revision participates in compliance revisions.

## 5. Vulnerability processing

### 5.1 Observations and report association

Each VMS entry represents a container observation for a workload target: canonical target identity uses cluster ID, API group, normalized kind, namespace (empty for cluster-scoped kinds), name and optional UID. Invalid target identity becomes an unattributed observation/diagnostic.

Report resolution:

1. `vulnerabilitiesRef.all` is resolved by explicit report reference (kind must be `vulnerabilitymanifest(s)`, namespace fallback to summary storage namespace then configured operator namespace).
2. If no usable all-reference, a unique full report matching the exact digest (and compatible platform/scan ID when available) is used.
3. `vulnerabilitiesRef.relevant` is resolved separately and only produces per-exposure `inUse` decisions when the relevant report is valid, non-partial and compatible by digest/scan ID.
4. Namespace fallback requires corroboration by digest or scan ID.
5. Report validation checks UID/resourceVersion, full (not filtered) report, payload/validity, digest/platform/scan conflicts, and required digest identity.

Outcomes are `analyzed`, `pending`, `unsupported`, `failed`, `unresolved`. Producer statuses such as unsupported/failed/pending take precedence; malformed/failed report payloads, missing references, digest/platform/scan conflicts and invalid references produce explicit unresolved/failed/unsupported outcomes with bounded reason codes. Orphan reports are retained for unrestricted operators; unattributed observations are surfaced as diagnostics/partial gaps.

### 5.2 Findings, severity, CVSS, fixes and relevance

- Advisory identity normalizes CVE IDs to uppercase display labels; non-CVE advisories use normalized provider namespace + ID. Package identity prefers validated normalized PURL, otherwise distro/type/name/version fallback.
- Findings are deduplicated per advisory + package identity per image identity (cluster/digest/platform). Multiple visible reports merge evidence deterministically.
- Severity buckets: `Critical > High > Medium > Low > Negligible > Unknown`. Unrecognized values count as unknown and increment a diagnostic; conflicting recognized severities select the highest and set `conflictingEvidence`.
- CVSS: finite base score in `[0,10]` (0 valid); selects highest score with version precedence (`4.0`, `3.1`, `3.0`, `2.0`, `1.0`, etc.) and deterministic source tie-break. `epss` and `exploitable` are always `null`.
- Fix normalization: `fixed` or nonempty fixed versions without contradiction → available; `not-fixed`/`wont-fix` without versions → unavailable; contradictory state/versions and missing evidence → unknown/null. Versions are deduplicated, max 32, never sorted into a prescribed upgrade order.
- `inUse` is per exposure: true/false only from a verified relevant report; otherwise `null`. The runtime relevance filter matches `true`, `false` or `unknown`.
- Counting units: unique advisories, package variants, distinct image findings, container exposures, affected images and affected workloads. Exposures are per observation/finding; summary calculations use authorized, filtered exposures.

### 5.3 Coverage and diagnostics

Coverage basis is `observed-container-records`: distinct authorized container observations from VMS. `coveragePercent = analyzed / observed * 100` (rounded to two decimals) when observed > 0, else `null`; pending, unsupported, failed and unresolved observations are counted separately. `coveragePercent: null` is distinct from zero.

Diagnostics include invalid/unattributed records, missing reports/references, invalid matches omitted during decode, unknown severity values, report failures, and association reasons. The Diagnostics tab supports search, inventory filters, diagnostic status filtering, sorting and detail pages.

## 6. Compliance processing

### 6.1 Evaluations and resources

WCSS summaries provide per-resource control evaluations. For each canonical target + control ID, the newest evaluation by scan time (then deterministic source-key tie-break) is selected. Conflicting evaluations at the same scan time keep an `other` outcome with `subStatus: conflicting` and evidence unavailable. Control severity defaults to `Unknown` when missing.

Results normalize case-insensitively to `passed`, `failed`, `skipped`, `excepted` or `other`. Resource/control aggregate result precedence: failed > other (indeterminate) > passed > excepted > skipped > no_data. Catalog membership is pinned: 11 frameworks, 295 control IDs in the union, `allcontrols` has 294 (`C-0327` only in `agent-runtime-hardening`). Observed IDs outside the catalog are tracked as unmapped.

### 6.2 Scoring

For the selected control population `P`:

- Framework selected: `P` = catalog controls in that framework; `catalogControls` = `|P|`; `scoreSource = catalog-reconstructed`.
- No framework selected: `P` = observed control IDs; `catalogControls = null`; `scoreSource = observed-controls`.
- A control is evaluated when `passed + failed > 0`; its fraction is `passed / (passed + failed)`.
- `observedScore = round2(mean(fraction over evaluated controls) × 100)`, equal weight per evaluated control. Not weighted by resource count or `scoreFactor`.
- `fullyPassedControls` counts evaluated controls with zero failures; `fullyPassedPercent = round2(fullyPassed / evaluated × 100)`.
- `evaluatedControls`, `observedControls`, `failedControls`, `skippedOnlyControls`, `noDataControls`, `unscoredControls`, `failedEvaluations`, `failedResources`, `controlCoveragePercent` (`evaluated / catalogControls` when framework selected) follow the same population.
- `upstreamComplianceScore` is always `null`.

Score population uses namespace, kind and selected framework only. Table search, severity/status filters and pagination never change summary scores. Failed-evaluation severity counts count each failed resource–control pair once using that evaluation's severity.

### 6.3 Evidence collection and sanitization

When `evidenceMode: sanitized`, the syncer plans WCS objects matching targets that have failed WCSS evaluations within the allowed deployment scope. Only referenced/current WCS objects are fetched; enrichment workers and bounded slices limit work.

Evidence joins by canonical target identity plus matching scan time. If multiple WCS candidates match a target/time, the one whose storage key equals the selected WCSS summary key is preferred when unique; otherwise evidence is `withheld`. Evidence states:

- `disabled`: profile sets `evidenceMode: disabled`; failed evaluations show catalog guidance only.
- `pending`: no WCS candidate yet and no global evidence failure; catalog guidance.
- `unavailable`: WCS forbidden/unavailable/not discovered, invalid WCS spec, missing control, or no usable rule details after sanitization without unsafe content; catalog guidance when available.
- `withheld`: matching candidate is ambiguous, or rule/path data contained unsafe/unsanitized content; includes an explicit withheld marker plus catalog guidance.
- `ready`: sanitized rule/path/rule-name evidence is available.

Sanitizer rules:

- Rule names must be safe bounded tokens without spaces/`=` and max 512 characters.
- Field paths accept dotted paths, numeric indexes and safe Kubernetes-style map keys in brackets, e.g. `spec.template.spec.containers[0].securityContext.privileged` and `metadata.labels[pod-security.kubernetes.io/enforce]`. Values/commands/unsafe characters are rejected.
- `fixPathValue` and `fixCommand` are never emitted.
- Rules with no path details (empty path objects or no paths) still produce safe rule-name evidence + catalog guidance.
- Multiple rules/paths are deduplicated, sorted deterministically and carry reviewed catalog remediation guidance when available.
- Evaluation detail fetches and displays evidence list/guidance for every state; non-ready states show explicit alert plus withheld markers/catalog guidance where present.

Evidence counts by state (`ready`, `pending`, `withheld`, `unavailable`, `disabled`) sum to failed evaluations when scoring is available. Optional evidence loss triggers `evidence_unavailable`/`evidence_withheld`/`partial_data` warnings but never reduces measured evaluation counts.

## 7. Background reconciliation and publication

### 7.1 Scheduling

Enabled sources: VMS, VM, WCSS, plus WCS in sanitized mode. Default intervals as in §3.1; scheduling applies deterministic `0.9×–1.1×` jitter per source and runs discovery on its own interval. A single pass executes vulnerability and compliance pipelines concurrently; each pipeline handles its sources independently. Pending detail GETs and dependencies are processed even when an inventory interval is not due.

Forced passes (operator **Sync now**) are coalesced: at most one active pass and one queued follow-up; cooldown returns `429` with `Retry-After`. First-sync progress is published while either domain is unpublished: phase `listing`, then `fetching` with total/completed record counts, then `complete`; UI progress polling is monotonic and stops polling `/summary` during active initial sync, refreshing once completion is observed.

### 7.2 Inventory, caching and version checks

Metadata inventory stores entries by source + namespace/name with UID, resourceVersion and a desired fingerprint including annotation metadata and decoder generation. Successful complete inventory applies additions/changes/deletes; the cache drops missing keys only after a complete successful walk. Failed walks never infer deletions. An empty inventory after nonempty cache can require confirmation to avoid wiping state on transient gaps.

Object detail GETs run only for entries where `needed` (for VM/WCS dependencies) and cached version/fingerprint differs from desired. Clean passes perform zero detail GETs. A changed summary schedules referenced VM/WCS work even if referenced metadata version is unchanged. Failed GETs record a failure code, never advance loaded version, and retry on later passes. Forbidden/unauthenticated required-source access clears caches for that source and gates the affected domain; optional WCS denial clears/purges evidence without blocking compliance summaries.

Snapshot fingerprints cover discovery error/denial state, source cache keys/fingerprints/loaded/failure state, authorization denied flags, missing VM refs, evidence flags and catalog revision. If the domain fingerprint is unchanged, the previous snapshot is reused and only attempt/sync timestamps are updated; changed domains rebuild.

### 7.3 Freshness and degraded states

- `lastInventoryAt` records successful complete source inventories.
- `lastSyncAt` advances only when a domain was active in the pass, required inventories succeeded and primary data is complete.
- Required-source denial/error marks domain unavailable/stale while retaining the last good snapshot until `staleServeSeconds`; after expiry read gates return `503 sync_unavailable`.
- `partial` is set for failed/placeholder summaries, missing/unusable reports, unresolved/pending/unsupported observations, unresolved references, quarantined/unattributed compliance records or optional evidence gaps.
- `empty` is returned when the visible snapshot/scope has no observations/resources/evaluations and is not partial; null measured counts remain distinct from zero.
- Read gates: access denied → `503 source_access_denied`; no initial publication → `503 initializing` with `Retry-After: 2` (or `sync_unavailable` from `/sync` status when appropriate); stale beyond horizon or unavailable without snapshot → `503 sync_unavailable` with `Retry-After: 5`.
- Sync request endpoints operate only on the accepting replica and publish `replicaId`, `coalesced`, `requestId` and `pollAfterSeconds`.

## 8. Query and API semantics

### 8.1 Transport and routes

Base path: `/api/plugins/apoorva64-kubescape-app/resources/v1`. Responses are JSON with `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Server errors use `{"error":{"code","message","requestId"}}`. The full wire schema is in `kubescape-security.openapi.yaml`.

Routes:

- **Vulnerabilities:** `/vulnerabilities/summary`, `/ranking`, `/cves`, `/cves/{id}`, `/cves/{id}/packages`, `/cves/{id}/images`, `/cves/{id}/workloads`, `/packages/{id}`, `/images`, `/images/{id}`, `/workloads`, `/workloads/{id}`, `/workloads/{id}/containers`, `/findings`, `/exposures`, `/namespaces`, `/diagnostics`.
- **Compliance:** `/compliance/summary`, `/frameworks`, `/controls`, `/controls/{id}`, `/resources`, `/resources/{id}`, `/evaluations`, `/evaluations/{id}/evidence`.
- **Filters:** `/filters?domain=vulnerabilities|compliance&field=namespace|kind|severity|status|framework`.
- **Operational (operator + unrestricted):** `GET /status`, `GET /sync`, `POST /sync` with `{}` body.

### 8.2 Parameters and validation

Allowed query keys are route-specific; unknown keys fail with `400 invalid_request`. Repeated `namespace`/`kind` values are comma-split/trimmed/deduplicated, max 50 each and value max 256 chars; `severity` accepts up to 6 exact labels. `fixable`/`inUse` accept `true|false|unknown`. `search` trims and allows 1–128 characters. ID filters validate opaque identifier format. `limit` is 1–200 (default 50); `offset` 0–1,000,000. `sort` max 64 chars, `order` `asc|desc`; single-valued parameters reject duplicates. Query parameters with NUL/CR/LF are rejected. Request target length is capped (`maxRequestTargetBytes`).

Sort keys by endpoint:

| Endpoint family | Allowed sort fields |
| --- | --- |
| Advisories | `severity`, `cvss`, `id`, `affectedImages`, `affectedWorkloads`, `lastScanAt` |
| Advisory packages | `name`, `severity`, `affectedImages`, `affectedWorkloads` |
| Images/Workloads/Namespaces | `critical`, `high`, `findings`, `name`, `lastScanAt` |
| Workload containers | `name`, `outcome`, `lastScanAt` |
| Findings | `severity`, `cvss`, `advisory`, `package`, `lastScanAt` |
| Exposures | `severity`, `workload`, `advisory`, `lastScanAt` |
| Diagnostics | `observedAt`, `outcome`, `reason` |
| Compliance controls | `status`, `severity`, `id`, `name`, `observedScore` |
| Compliance resources | `status`, `severity`, `name`, `failedControls`, `lastScanAt` |
| Compliance evaluations | `severity`, `status`, `controlId`, `resource`, `lastScanAt` |
| Compliance frameworks | `name`, `observedScore`, `evaluatedControls`, `failedControls` |
| Evaluation evidence | `ruleName`, `id` |
| Filters | `label` |

Default order is descending for severity-like/scan/compliance evaluations and ascending for name/id/status/control/resource; UI toggles order when re-clicking active sort and resets page offset while preserving page size. All detail-page tab tables use the same server-side sort/order contract via `useTableSort`.

### 8.3 Revisions and metadata

`meta.revision` is a deterministic hash over domain, cluster ID, authorization scope fields, inventory selectors, schema rules version, catalog revision where applicable, visible resources/evaluations/observations and normalized evidence (clocks/retries/sort/search/page are excluded). Requests with `revision` mismatching the recomputed revision for the same scope return `409 revision_changed` with no rows. Frontend caches and conflict handling clear cached data and reload.

`meta` includes `domain`, `revision`, `catalogRevision` (compliance), `state`, `refreshing`, `scanAge` (`current|old|mixed|unknown`), `lastScanAt`, `oldestScanAt`, `unknownScanTimes`, `lastSyncAt`, `lastSyncAttemptAt`, `generatedAt` and bounded `warnings[]` with `code`, `message`, `count` (nullable). Warning counts are computed from the authorized scope.

### 8.4 Query admission and limits

Queries acquire `queryConcurrency` slots; excess requests wait up to `queryTimeoutSeconds` while at most `queryWaiters` waiters queue. Exhausted waiters return `429 rate_limited`; timeouts return `504 query_timeout`. Responses exceeding `maxResponseBytes` return `422 response_too_large`. The standard error mappings are:

| HTTP | Codes |
| --- | --- |
| 400 | `invalid_request`, `invalid_filter` |
| 401 | `unauthenticated` |
| 403 | `forbidden` |
| 404 | `not_found` |
| 405 | `method_not_allowed` (with `Allow`) |
| 409 | `revision_changed` |
| 413 | `request_too_large` |
| 414 | `uri_too_long` |
| 422 | `response_too_large` |
| 429 | `rate_limited` |
| 500 | `internal_error` |
| 503 | `initializing`, `sync_unavailable`, `source_access_denied`, `invalid_config` |
| 504 | `query_timeout` |

### 8.5 UI behavior

- **Grafana integration:** `PluginPage` uses Grafana's built-in top-bar breadcrumbs (`pageNav`) with scoped parent links and active-page headings; custom content headers provide title/badges/freshness/back links. `SyncNowButton` and initial-sync progress use operator status routes and hide on permission denial, with viewer fallback polling until initial sync finishes.
- **Filter/URL state:** filters, tab, sort, order, limit, offset, framework and search are encoded in URL query parameters; changing scope/tab resets offset; invalid URL values fall back safely. ScopeBar namespaces/kinds come from authorized `/filters` choices. Search is debounced 250 ms; max length 128.
- **Pagination:** rows per page options 25/50/100 (default 50); Previous/Next; range display; active filter summary with clear action. Detail pages keep per-scope pagination state and reset offset on sort changes while preserving limit.
- **States/alerts:** status banner renders initializing progress, stale/partial/empty/refreshing/warning alerts, auth/scope denial, revision conflicts, retry actions and timeout/rate-limit/too-large guidance.
- **Accessibility:** charts include hidden text tables and ARIA labels; tables have captions, sortable headers with `aria-sort` and accessible sort button labels; links/tabs/actions have accessible labels.
- **Detail navigation:** CVE/Package/Image/Workload/Namespace/Diagnostic detail pages include Grafana breadcrumbs (e.g., `Vulnerabilities → Packages → name`), back links preserving scope and sortable child tabs. Compliance Control/Resource/Evaluation/Namespace pages stay within Compliance routing and breadcrumbs.

## 9. Metrics, tracing and operations

### 9.1 Prometheus metrics

Metrics are registered under namespace `kubescape`, subsystem `plugin` (`kubescape_plugin_*`):

- Sync: `sync_total{domain,result}`, `sync_duration_seconds{domain,result}`, `sync_last_success_timestamp_seconds{domain}`, `sync_objects_total{resource,change}`, `sync_pending_objects{resource,reason}`.
- Storage transport/cache: `kubernetes_requests_total{resource,verb,status_class,purpose}`, `kubernetes_request_duration_seconds{resource,verb}`, `kubernetes_decoded_bytes_total{resource,verb}`, `limiter_wait_seconds{resource}`, `kubernetes_throttled_total{resource}`, `cache_entries{resource}`, `cache_lookups_total{resource,outcome}`, `rejected_objects_total{resource,reason}`.
- Snapshots/queries: `snapshot_build_duration_seconds{domain}`, `snapshot_publications_total{domain}`, `snapshot_content_age_seconds{domain}`, `inventory_age_seconds{resource}`, `query_duration_seconds{route_group}`, `query_response_bytes{route_group}`, `query_errors_total{route_group,reason}`, `authz_denied_total{route_group,reason}`, `revision_conflicts_total{domain}`.

Labels are bounded route/resource/domain/result values; telemetry failures are recovered so ingestion is unaffected. No CVE IDs, namespaces, users, object names, URLs, digests or revision tokens are labels.

### 9.2 OpenTelemetry tracing

`pkg/telemetry` uses Grafana plugin SDK's default tracer, which becomes OTLP-capable when Grafana enables plugin tracing and `[plugin.apoorva64-kubescape-app] tracing = true`. Spans cover plugin initialize/build/reload/health, API request + auth decision + query preparation/execution, sync pass/discovery/inventory/fetch/snapshot, and storage HTTP requests with W3C `traceparent` propagation on outbound requests. Span attributes use bounded route/source/domain/result/count/error-code values only; raw URLs/namespaces/IDs/content/secrets are not attached. `EndSpan` records only a bounded `error.code` and status.

### 9.3 Logging and diagnostics

Application logs are emitted via the SDK logger under plugin logger `plugin.apoorva64-kubescape-app`. Configuration stages/reasons, config loaded summary (profile ID/cluster ID/context namespace/connection/evidence mode/ceiling count), reload outcomes, health results, audit authorization/query events and fixed denial/result codes are logged. Raw kubeconfig, tokens, report payloads, CVE descriptions, query values and credentials are never logged.

Recommended diagnosis:

- `GET /api/plugins/apoorva64-kubescape-app/health` for bounded Storage connectivity.
- `GET .../resources/v1/status` (operator) for sources/domains/progress/warnings and replica ID.
- `GET .../resources/v1/scans` (operator) for read-only scan CronJobs and Jobs/results (including failure reason/message) in the Kubescape namespace.
- `GET .../resources/v1/sync` (operator) for domain warnings/pending plus orphaned/unattributed counts.
- `POST .../resources/v1/sync` with `{}` to request reconciliation (not a scanner trigger).

## 10. Verification and reference versions

- Pinned Storage schema base types: Kubescape Storage `v0.0.451`; catalog: regolibrary revision `87c3605d0c85901a734eb5ae43152c85bcaf4ecb` (11 frameworks, 295 union controls).
- Minimum Grafana: `13.2.0`. Verified locally with Grafana `13.2.0` (plugin `1.0.27`) and documented Helm example with Grafana Community chart `15.5.3` (Grafana `13.4.1`).
- Backend verification: `go test ./pkg/...`, `go vet ./pkg/...`; race tests supported. Coverage includes normalization/counting/fix/CVSS, vulnerability/compliance projections, filtering/sorting/pagination, profile/authorization/scope rejection, mounted-kubeconfig security, bounded decoding/truncation, list pagination/410/loop handling, retry/stale/access-denial paths, snapshot reuse, revision conflicts and sanitized evidence.
- Frontend verification: `npm run typecheck`, `npm run lint`, `npm run test:ci` (45 tests), production build (`npm run build`) and Playwright E2E (`npm run e2e`) covering app navigation, configuration display-name save, tabs and sort behavior.
- Live local verification: plugin `1.0.27` on Grafana 13.2.0 with mounted-kubeconfig and Storage v0.0.451; vulnerability and compliance domains ready; 234 failed evaluations with 234 ready evidence records and zero withheld/unavailable/disabled; all main tabs, detail tabs, breadcrumbs and sort requests verified.
- Docker Compose sandbox verification: fresh k3s v1.31.1 cluster with Kubescape operator 1.43.0, demo workloads and scans produced 844 unique advisories / 1484 image findings across 4 workloads, 140+ failed compliance evaluations with all evidence records ready, and Grafana plugin health `OK` with state `ready`. Profile provisioning is entirely through Grafana `jsonData.profile`; `KUBESCAPE_SECURITY_PROFILE` and `grafanaNamespace` are removed.

## 11. Docker Compose sandbox

The root [`docker-compose.yaml`](../docker-compose.yaml) provides a full local evaluation environment for `docker compose up --build`:

| Service | Implementation |
| --- | --- |
| `cluster` | `rancher/k3s:v1.31.1-k3s1` with `server --disable=traefik --disable=servicelb --disable=metrics-server --write-kubeconfig=/output/admin.kubeconfig --tls-san=cluster`, `privileged: true`, persistent `k3s-data` volume and `/output` shared volume. Healthcheck polls `/readyz` with the internal kubeconfig. |
| `bootstrap` | One-shot Alpine image with pinned `kubectl v1.31.1` and `helm v3.16.2`. Waits for kubeconfig/API/node readiness, rewrites the kubeconfig server to `https://cluster:6443`, writes `/output/config` for Grafana, applies `sandbox/demo-workloads.yaml`, runs `helm upgrade --install` for the vendored `kubescape-operator-1.43.0.tgz` chart, triggers `kubescape-scheduler` and `kubevuln-scheduler` Jobs, then polls Storage until vulnerability manifests contain real matches and WCSS detail contains failed controls. Exits 0 when data is ready; exits non-zero with diagnostics on timeout. |
| `grafana` | Multi-stage image: `node:26.4.0-bookworm-slim` builds frontend, `golang:1.27.3-bookworm` builds the backend, and `grafana/grafana:13.2.0` receives the plugin at `/var/lib/grafana/plugins/apoorva64-kubescape-app`. Mounts `/etc/kubescape-kube/config` and `sandbox/provisioning/plugins/apps.yaml`, which provides the deployment profile in Grafana `jsonData.profile`; `GF_PATHS_DATA=/var/lib/grafana/data` keeps plugin files from the image visible while persisting Grafana data; admin credentials are `admin`/`admin`. |

`docker compose up --build` starts the services in dependency order (`cluster` healthy → `bootstrap` completed successfully → `grafana`). The bootstrap workload manifest supplies vulnerable images (`httpd:2.4.49`, `nginx:1.14.2`, `redis:6.2.6`, `busybox:1.28`) and broken-practice pod settings (privileged/root/host namespaces/capabilities/missing limits). The Kubescape values disable node-agent/admission/runtime capabilities, enable vulnerability/configuration scanning and continuous scanning for `demo-apps`/`default`, and disable persistence. The vendored chart uses Kubescape operator `1.43.0` images (`operator v0.2.307`, `storage v0.0.451`, `kubevuln v0.3.615`, `kubescape v4.0.23`, `kubescape-ops-tool 0.2.0-r1`).

The sandbox profile in `sandbox/provisioning/plugins/apps.yaml` is provisioned into Grafana `jsonData.profile` and uses mounted-kubeconfig against `/etc/kubescape-kube/config`, `kubeContextNamespace: default`, wildcard namespace ceiling/bindings, `evidenceMode: sanitized`, short 20-second source intervals and 20 req/s limits for responsive local sync. The Grafana plugin and provisioning are static files under `sandbox/`; generated kubeconfig and cluster/Grafana data live in named Docker volumes. Use `SANDBOX_GRAFANA_PORT` to change host port 3000, `SANDBOX_SCAN_TIMEOUT_SECONDS` to change the 900-second scan timeout, and `docker compose down -v` for a clean reset. The sandbox is a local development tool only (privileged container, default credentials, unsigned plugin and intentionally vulnerable workloads).

The lightweight E2E/Playwright stack is preserved in [`docker-compose.e2e.yaml`](../docker-compose.e2e.yaml) and is what CI uses.

## 12. Development and deployment references

- Build/test/generators: [`CONTRIBUTING.md`](../CONTRIBUTING.md)
- Installation and Helm example: [`README.md`](../README.md)
- Minimal non-Helm RBAC: [`deploy/rbac.yaml`](../deploy/rbac.yaml)
- Provisioning/profile examples: [`provisioning/plugins/apps.yaml`](../provisioning/plugins/apps.yaml), [`sandbox/provisioning/plugins/apps.yaml`](../sandbox/provisioning/plugins/apps.yaml), [`tests/provisioning/plugins/apps.yaml`](../tests/provisioning/plugins/apps.yaml)
- Wire contract: [`kubescape-security.openapi.yaml`](kubescape-security.openapi.yaml)
- Screenshots: [`docs/screenshots/`](screenshots/)
