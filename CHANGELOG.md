# Changelog

## 1.0.27 (2026-12-31)

- Add a System view screenshot and document the read-only scan schedule/result operations view in the README and specification.

## 1.0.26 (2026-12-31)

- Add a **System** tab showing Kubescape runtime details, live scan-reconciliation progress, sync-domain state and source health.
- Add read-only `GET /resources/v1/scans` for `batch/v1` scan CronJobs and Jobs in the Kubescape namespace, including scan type, schedule, latest result and failure reason/message details.
- Show scan CronJob schedules and latest results plus Kubescape vulnerability/posture scan Jobs with `Complete`, `Failed`, `Running` and `Pending` statuses, counts, durations and failure details.
- Add read-only `batch/v1` `cronjobs` and `jobs` permissions to RBAC examples/docs and extend the OpenAPI contract.
- Add backend and frontend tests for the System tab and scan-status endpoint.

## 1.0.25 (2026-12-25)

- Set the plugin author metadata to `apoorva64` in `plugin.json` and `package.json`.

## 1.0.24 (2026-12-25)

- Remove `KUBESCAPE_SECURITY_PROFILE` and mounted profile-file loading/reload support; deployment profiles are now loaded only from Grafana plugin `jsonData.profile` (or flat `jsonData` profile fields).
- Remove the deprecated `grafanaNamespace` profile field and migration alias; strict JSON/YAML parsing now rejects it as an unknown field.
- Move sandbox and E2E profiles into Grafana provisioning `jsonData.profile` and remove profile-file mounts/environment overrides.
- Remove obsolete YAML profile examples and update README, SPEC and contributing documentation.

## 1.0.23 (2026-12-25)

- Add a full Docker Compose sandbox: `docker compose up --build` starts a k3s cluster, installs Kubescape operator 1.43.0, deploys intentionally vulnerable/misconfigured demo workloads, triggers posture and vulnerability scans, and starts Grafana with the plugin connected and populated.
- Add sandbox profile, vulnerable workload manifest, pinned Kubescape chart values, bootstrap script/image, Grafana builder image, provisioning and shared kubeconfig/cache volumes.
- Move the lightweight Playwright/E2E Compose stack to `docker-compose.e2e.yaml`; update CI, contributing docs and npm scripts accordingly.
- Document the sandbox workflow and verification results in README and docs/SPEC.md.

## 1.0.22 (2026-12-25)

- Rewrite README and docs/SPEC.md to describe the implemented plugin behavior, configuration, scoring, evidence, API, operations and known limitations.
- Add fresh UI screenshots to README, docs and plugin metadata for Overview, Vulnerabilities, CVE detail, Package detail, Workload detail, Compliance, Evaluation evidence, and Compliance namespace views.
- Refresh the in-plugin README to match current navigation, sorting and evidence features.

## 1.0.21 (2026-12-25)

- Add server-backed sorting to every detail-page tab table across CVE, package, image, workload, namespace, control, resource, compliance namespace and evaluation views.
- Add sortable headers for all backend-supported columns on the main Vulnerabilities tabs.
- Reset pagination when changing sort order while preserving the selected rows-per-page value.

## 1.0.20 (2026-12-25)

- Accept Kubernetes-style map-key field paths such as `metadata.labels[pod-security.kubernetes.io/enforce]` in evidence sanitization so valid WCS evidence is no longer unnecessarily withheld.
- Keep failed WCS rules visible when the producer emits empty path entries by falling back to the sanitized rule name and catalog guidance.
- Disambiguate duplicate WCS objects for the same target by matching the selected WCSS storage key.
- Show catalog guidance and explicit withheld markers on evaluation detail pages for non-ready evidence states.

## 1.0.19 (2026-12-25)

- Re-enable sanitized WCS evidence collection in the example deployment profiles, provisioned Grafana profile and e2e profile.
- Enable the `workloadconfigurationscans` get/list rule in the README Helm values by default and update profile guidance.

## 1.0.18 (2026-12-25)

- Add missing category segments to Grafana breadcrumbs for every detail page: CVEs, Images, Packages and Compliance Namespaces, matching the existing Workloads, Namespaces, Diagnostics, Controls, Resources and Evaluations trails.

## 1.0.17 (2026-12-25)

- Replace the custom breadcrumb component with Grafana's built-in top-bar breadcrumbs driven by `PluginPage.pageNav`.
- Preserve scoped Compliance and Vulnerabilities links in the breadcrumb parent chain and keep back links scoped.
- Add unit coverage for the `pageNav` trail builder and page-level breadcrumb wiring.

## 1.0.16 (2026-12-25)

- Add breadcrumb navigation across Overview, Vulnerabilities, Compliance and all detail views.
- Add a dedicated Compliance namespace detail page with Overview, Controls, Resources and Evaluations tabs; Compliance namespace links now stay within Compliance instead of opening Vulnerability namespace views.
- Preserve scope query parameters and add parent-section links in detail breadcrumbs and back links.

## 1.0.15 (2026-12-25)

- Add dedicated package detail view with package metadata, severity/fix summary and CVEs, Images, Workloads, Findings and Exposures tabs.
- Add clickable package links from CVE package variants and findings tables.
- Add missing namespace links across workload, resource, exposure, diagnostic and evaluation views; link diagnostic targets to workloads.

## 1.0.14 (2026-12-25)

- Keep the first-sync progress percentage monotonic when additional work is discovered during initialization, preventing backward jumps.

## 1.0.13 (2026-12-25)

- Stop polling `/summary` while the first sync is active; rely on `/sync` progress completion to trigger one refresh, preventing progress-bar flicker and redundant summary requests.
- Keep a slower summary retry fallback for users without operator sync-status access.

## 1.0.12 (2026-12-25)

- Show a first-sync progress bar during initialization with live record progress and automatic refresh when the first snapshot publishes.
- Keep the first-sync progress UI mounted while `/summary` retry requests are in flight, preventing flicker during initialization.

## 1.0.11 (2026-12-23)

- Raise configurable sync scale limits to 100 req/s, burst 200, 16 GET workers and 8 heavy GET workers.
- Reserve decode budget from response Content-Length when available, raise the default decode budget to 128 MiB and return reservations after decoding.
- Reuse unchanged published snapshots on clean sync passes and only rebuild dirty domains.
- Run vulnerability and compliance sync pipelines concurrently.
- Update example profiles and document large-cluster tuning.

## 1.0.10 (2026-12-23)

- Fix Go staticcheck lint findings in tracing and in-cluster tests.
- Give native select controls (rows per page, row status, diagnostic status) an explicit 32px height and consistent shared styling.

## 1.0.9 (2026-12-23)

- Add OpenTelemetry tracing across API requests, query preparation, sync passes, discovery/inventory/fetch, snapshot publication, health checks, plugin startup/reload, and Kubernetes Storage requests with W3C propagation. Span attributes remain bounded and secret-free; document Grafana OTLP configuration.
- Use the Grafana Helm chart's `rbac.extraClusterRoleRules` for plugin Storage RBAC instead of a separate `deploy/rbac-helm.yaml` manifest.

## 1.0.8 (2026-12-23)

- Log the authenticated Grafana role, context/expected namespace and a fixed denial reason for blocked authorization requests.
- Log 5xx query failures (`query_error`) with the query role and fixed error code.
- Rename the profile field `grafanaNamespace` to `kubeContextNamespace`; the old key remains accepted as a migration alias.
- Document how to view Grafana backend logs and diagnose 503 responses.

## 1.0.7 (2026-12-23)

- Add detailed, secret-free configuration error logging for invalid profile settings and startup failures.
- Fix in-cluster mode when Grafana filters `KUBERNETES_SERVICE_HOST`/`KUBERNETES_SERVICE_PORT` from backend plugin processes; fall back to the standard Kubernetes service DNS endpoint with the projected service account token and CA.
- Document Helm installation with the Grafana Community chart, chart-created ServiceAccount RBAC (`deploy/rbac-helm.yaml`), and the plugins provisioning sidecar.
- Document static `CGO_ENABLED=0` backend builds for Docker/distroless deployments.

## 1.0.6 (2026-12-23)

- Fix rows-per-page selection on dedicated detail tables.
- Document plugin installation from ZIP archives.

## 1.0.5 (2026-12-23)

- Add explicit `"*"` all-namespaces wildcard support for `namespaceCeiling` and bindings.
- Move profile configuration into Grafana plugin `jsonData.profile`.
- Add sync progress bar and disable optional evidence collection in the example profiles.

## 1.0.4 (2026-12-23)

Initial release.
