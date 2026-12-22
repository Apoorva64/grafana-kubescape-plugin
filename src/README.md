# Kubescape Security for Grafana

Read-only Grafana app plugin for Kubescape Storage vulnerability and compliance views.

- **Vulnerabilities**: unique advisories, package variants, image findings, container exposures, affected images/workloads, six severities, CVSS, fixes, nullable runtime relevance, coverage and diagnostics.
- **Compliance**: pinned 11-framework / 295-control catalog, equal-weight observed control score, failed evaluations by severity, resources, evidence states and sanitized rule-path guidance.
- **Safety**: deployment-owned profile, server-side namespace/cluster/action authorization, read-only Kubernetes RBAC, bounded background reconciliation, immutable in-memory snapshots, scoped content revisions, no raw reports/credentials/remediation commands in the browser.
- **Contract**: API `/v1` per `docs/kubescape-security.openapi.yaml`; implementation baseline `docs/SPEC.md` Revision 3.0.

See the repository root `README.md` for build, profile configuration, RBAC, scoring definitions, limits, metrics and the operations runbook.
