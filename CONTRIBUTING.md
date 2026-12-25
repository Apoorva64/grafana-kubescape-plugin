# Contributing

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
- Docker and Docker Compose for the local Grafana and Playwright tests.
- Kubernetes cluster with the Kubescape operator/storage installed and scan data present for live verification. The adapter targets Storage **v0.0.451** / JSON schemas as served by discovery.

## Build and test

### Backend

```bash
go test ./pkg/...
go test -race ./pkg/...
go vet ./pkg/...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/gpx_backend ./pkg
# Grafana's backend loader resolves the platform-suffixed executable name on Linux/amd64.
cp dist/gpx_backend dist/gpx_backend_linux_amd64
```

`mage -v` is also supported by the scaffold toolchain to build plugin binaries for configured platforms. The base executable declared in `src/plugin.json` is `gpx_backend`; Grafana loads the platform-specific `gpx_backend_<os>_<arch>` binary.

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

### End-to-end tests

The repository includes a test-only profile in `tests/provisioning/plugins/apps.yaml` and a dummy kubeconfig in `tests/kubeconfig.e2e.yaml`. They let the backend start without a Kubernetes cluster so the Playwright tests can exercise navigation, tabs and configuration in CI.

```bash
# Build the plugin into dist first
npm run build
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/gpx_backend ./pkg
cp dist/gpx_backend dist/gpx_backend_linux_amd64

# Start the test Grafana instance
ANONYMOUS_AUTH_ENABLED=false DEVELOPMENT=false GRAFANA_VERSION=13.2.4 docker compose -f docker-compose.e2e.yaml up -d --build

# Run Playwright tests
npm run e2e

# Stop the test Grafana instance
docker compose -f docker-compose.e2e.yaml down
```

For a real cluster with Kubescape scan data, run the full sandbox from the repository root with `docker compose up --build` (see the README “Quick start: Docker Compose sandbox” section). The root `docker-compose.yaml` starts k3s, installs Kubescape, deploys vulnerable workloads and starts Grafana with the plugin connected. The `docker-compose.e2e.yaml` stack above remains the lightweight cluster-free CI setup.

### Generators (offline, no runtime downloads)

```bash
# Pinned framework/control catalog (writes pkg/catalog/frameworks.json)
node scripts/generate-catalog.mjs --revision 87c3605d0c85901a734eb5ae43152c85bcaf4ecb

# Storage v1beta1 base types from the checked-in schema snapshot
node scripts/generate-storage-types.mjs
# or: go generate ./pkg/kubescape/storagev1beta1
```

Both generators are deterministic for identical input. Do not edit generated files by hand.

## Local install

1. Build both frontend and backend. The plugin directory must contain `plugin.json`, frontend assets (`module.js` etc.) and the `gpx_backend` executable.
2. Copy/package `dist/` as Grafana plugin ID `apoorva64-kubescape-app`, or build and install a ZIP archive as described in the README section **Install from ZIP**:
   - For self-hosted/unsigned development, set `GF_PLUGINS_ALLOW_LOADING_UNSIGNED_PLUGINS=apoorva64-kubescape-app` and use a development Grafana instance.
   - For distribution, sign the plugin through the supported Grafana signing process; do not use unsigned builds in shared production.
3. Provision the deployment profile in Grafana plugin `jsonData.profile` (see `provisioning/plugins/apps.yaml` or `tests/provisioning/plugins/apps.yaml`). The profile is never read from the browser.
4. Provide the read-only Kubernetes identity. In-cluster mode uses the Grafana pod service account; mounted mode uses the configured kubeconfig mount and context.
5. Provision or enable the app for the trusted Grafana organization (`provisioning/plugins/apps.yaml` is included).
