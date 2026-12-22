# Kubescape Security for Grafana

Read-only Grafana app plugin for Kubescape Storage vulnerability and compliance views.

## Requirements

- Grafana 13.2.0 or newer with app backend support.
- Kubescape Storage `spdx.softwarecomposition.kubescape.io/v1beta1` with generated scan records.
- A deployment-owned profile mounted at `/etc/apoorva64-kubescape-app/profile.yaml` and a read-only Kubernetes identity.

## Features

- **Vulnerabilities**: CVEs, workloads, images, namespaces and diagnostics with dedicated detail pages and inverse views; six severities, CVSS, fix availability, runtime relevance, coverage and diagnostics.
- **Compliance**: 11-framework / 295-control catalog, equal-weight observed control score, failed evaluations by severity, resources, evidence states and sanitized guidance.
- **Safety**: server-side authorization, read-only Kubernetes RBAC, bounded background reconciliation, immutable in-memory snapshots, scoped content revisions and no raw reports or credentials in the browser.

## Configure

1. Enable the app in the trusted Grafana organization.
2. Mount the deployment profile and read-only Kubernetes credential as described in the project documentation.
3. Optionally set a plain-text cluster display name on the plugin configuration page. No credentials or Kubernetes paths are accepted in Grafana settings.

See the [project documentation and deployment profile example](https://github.com/Apoorva64/grafana-kubescape-plugin#readme) for profile fields, RBAC, scoring definitions, limits and operations guidance.

## Links

- [Source repository](https://github.com/Apoorva64/grafana-kubescape-plugin)
- [License](https://github.com/Apoorva64/grafana-kubescape-plugin/blob/main/LICENSE)
- [Issue tracker](https://github.com/Apoorva64/grafana-kubescape-plugin/issues)
