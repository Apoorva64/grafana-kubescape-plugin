# Kubescape Security for Grafana

Read-only Grafana app plugin for Kubescape Storage vulnerability and compliance views.

## Requirements

- Grafana 13.2.0 or newer with app backend support.
- Kubescape Storage `spdx.softwarecomposition.kubescape.io/v1beta1` with generated scan records.
- A validated deployment profile in Grafana plugin `jsonData.profile` (or the optional `/etc/apoorva64-kubescape-app/profile.yaml` fallback) and a read-only Kubernetes identity.

## Features

- **Vulnerabilities**: CVEs, workloads, images, namespaces, diagnostics and package detail pages with inverse views, Grafana breadcrumbs, server-side filtering/sorting/pagination, six severities, CVSS, fix availability, runtime relevance, coverage and diagnostics.
- **Compliance**: 11-framework / 295-control catalog, equal-weight observed control score, framework cards, controls/resources/evaluations tabs, compliance namespace views, sanitized WCS evidence states, catalog guidance and evaluation evidence details.
- **Safety**: server-side authorization, read-only Kubernetes RBAC, bounded background reconciliation, immutable in-memory snapshots, scoped content revisions and no raw reports or credentials in the browser.

## Configure

1. Enable the app in the trusted Grafana organization.
2. Provision the profile and read-only Kubernetes identity as described in the project documentation. `provisioning/plugins/apps.yaml` includes an in-cluster service account example.
3. Optionally set a plain-text cluster display name on the plugin configuration page. Saving that page preserves the existing profile settings in `jsonData`; kubeconfig content and credential uploads are not accepted.

See the [project documentation and deployment profile example](https://github.com/Apoorva64/grafana-kubescape-plugin#readme) for profile fields, RBAC, scoring definitions, limits and operations guidance.

## Links

- [Source repository](https://github.com/Apoorva64/grafana-kubescape-plugin)
- [License](https://github.com/Apoorva64/grafana-kubescape-plugin/blob/main/LICENSE)
- [Issue tracker](https://github.com/Apoorva64/grafana-kubescape-plugin/issues)
