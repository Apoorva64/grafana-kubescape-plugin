# Grafana Kubescape Security App

**Product and engineering specification · Revision 3.0 · 22 December 2026**

| Decision | Contract |
|---|---|
| Status | Proposed implementation baseline. Supersedes the supplied v2.0 draft. |
| Repository and destination | `grafana-kubescape-plugin` · recommended repository location `docs/SPEC.md` |
| Plugin | `apoorva64-kubescape-app` · Grafana app with a Go backend and React pages |
| Runtime | One configured cluster per Grafana app instance and organization. Read-only access to Kubescape Storage through the Kubernetes API. |
| Primary deployment | Self-hosted Grafana. No additional application service, database, external cache, telemetry store or SaaS account. |
| Contract | Resource API `/v1`. Companion file [kubescape-security.openapi.yaml](kubescape-security.openapi.yaml) defines the wire types. Specification revision and API version change independently. |
| Audience | Platform engineers, implementers, security reviewers, operations and QA |

**The product promise.** A developer opens a severity card, expands an advisory, and sees which of their workloads use an affected image and which package has a fix. A security engineer can trace every count to scan evidence, see what is missing, and tell how recently that evidence was collected. Opening a row never causes a cluster read.

**Release boundary.** The app displays the latest usable observations from Kubescape. A summary proves that a scan record exists. It does not establish that the workload still runs, that every workload was scanned, or that a catalog framework was executed. Every screen must preserve those distinctions.

### How to use this document

Start with §§1–3 for product scope. Implement §§4–12 as one contract. Use §§13–17 for repository changes, operations, test fixtures and rollout. Keep the companion YAML beside this Markdown file. The examples describe proposed behavior. Live compatibility and performance remain release checks.

## Contents

1. [Scope and release decisions](#1-scope-and-release-decisions)
2. [User journeys and page behavior](#2-user-journeys-and-page-behavior)
3. [Runtime and ownership](#3-runtime-and-ownership)
4. [Security and configuration](#4-security-and-configuration)
5. [Kubescape data contract](#5-kubescape-data-contract)
6. [Identity and association](#6-identity-and-association)
7. [Vulnerability calculations](#7-vulnerability-calculations)
8. [Compliance calculations](#8-compliance-calculations)
9. [Reconciliation and publication](#9-reconciliation-and-publication)
10. [Freshness, coverage and degraded operation](#10-freshness-coverage-and-degraded-operation)
11. [Query semantics and consistency](#11-query-semantics-and-consistency)
12. [Resource API](#12-resource-api)
13. [Implementation boundaries](#13-implementation-boundaries)
14. [Operations and performance](#14-operations-and-performance)
15. [Verification and release criteria](#15-verification-and-release-criteria)
16. [Delivery and migration](#16-delivery-and-migration)
17. [Development and deployment reference](#17-development-and-deployment-reference)
18. [Evidence and compatibility references](#18-evidence-and-compatibility-references)

## 1. Scope and release decisions

### 1.1 Release requirements

**MUST** identifies a release requirement. **SHOULD** identifies a default that can change with a documented reason. **MAY** identifies optional behavior. Numeric budgets are proposed test thresholds. They do not describe measurements from a live deployment.

| ID | Release requirement | Acceptance evidence |
|---|---|---|
| R1 | Serve vulnerability, workload, image, namespace, diagnostics, framework, control and resource views from the app. | End-to-end journeys in §15. |
| R2 | Reconcile source objects in the background. Serve all user-facing data reads from published memory. | HTTP transport counters show zero Kubernetes calls caused by page reads, including cold detail expansion. |
| R3 | Separate distinct advisories, findings, exposures, failed evaluations and affected resources. | Golden datasets in §§7–8 produce exact totals. |
| R4 | Enforce the caller's scope before computing totals, relationships, times, revisions or filter suggestions. | A restricted user cannot discover an out-of-scope object through lists, details, diagnostics or aggregates. |
| R5 | Make incomplete evidence, stale data and unusable results distinguishable from measured zero. | Failure matrix in §10 and no-data tests in §15. |
| R6 | Keep request work bounded and prevent clients from combining incompatible pages. | Limits, cancellation, revision conflicts and replica tests. |
| R7 | Keep read credentials, raw reports, credentials embedded in workload data and unreviewed remediation values out of the browser and logs. | Redaction tests against synthetic canaries. |
| R8 | Support the medium profile without a persistent store. Publish larger-profile results separately. | Reproducible benchmarks, resource usage and signed-off compatibility matrix. |

### 1.2 Decisions that govern the entire design

| Decision | Reason and consequence |
|---|---|
| Use an app backend with `CallResource`. | The UI needs coordinated cards, lists and drill-downs. Native datasource queries and Grafana alert evaluation are separate future capabilities. |
| Maintain independent vulnerability and compliance snapshots. | An unavailable posture scan must not prevent image analysis. Each page uses one domain revision. There is no cross-domain transaction. |
| Fetch sanitized compliance evidence during background reconciliation. | Row expansion is lazy over HTTP to the plugin. An expansion never schedules a Kubernetes GET. Evidence may arrive after summary counts. |
| Start with incremental metadata polling. | Storage behavior is version-sensitive. Compare each object, avoid relying on collection revision equality, and measure costs before adopting watches. |
| Use distinct image findings as the unit for vulnerability severity cards. | A shared image contributes once across the selected set. Separate counters explain how many containers and workloads are exposed. |
| Keep source severity `Negligible` separate from `Unknown`. | The storage schema has two buckets. Six severity values must survive normalization, filtering, display and export to DTOs. |
| Show the score of observed evaluations as a reconstruction. | Namespaced summaries can lack framework membership, overall control status and skipped-resource semantics. Claim upstream equivalence only with the evidence in §8. |
| Grant access through a deployment-owned policy. | A Grafana organization administrator must not be able to point the backend at arbitrary credentials, grant an unrelated organization access, or widen the deployment's namespace ceiling. |
| Use a revision check for pages and details. | Deterministic matching across replicas avoids silently mixing scan generations. Keep only the current published view for new requests. |

### 1.3 Product limits

- Read scan output only. No cluster mutations, scan triggers, exception creation, remediation execution, direct registry access or requests to third-party vulnerability feeds.
- No historical store, first-seen date, change over 30 days, trend, invented risk score or implied exploitability. History requires a separate source of time-series or event data.
- No live workload inventory in the baseline. No required reads of Pods, Secrets, nodes, namespaces, Services or Endpoints. The app cannot detect an asset that has never produced a scan record.
- No registry inventory, attack paths, fleet aggregation, complete SBOM browser, automatic policy enforcement or full ARMO product parity. The interaction design uses the earlier ARMO-inspired mockup as a reference.
- Optional enhancements include validated watches, separate image inventory, a datasource backed by the same domain library, and externally sourced history. None may silently change existing metrics.

## 2. User journeys and page behavior

### 2.1 Navigation

| Surface | Route | Access |
|---|---|---|
| Vulnerabilities, default | `/a/%PLUGIN_ID%/vulnerabilities` | Authorized readers |
| Compliance | `/a/%PLUGIN_ID%/compliance` | Authorized readers |
| App configuration | `/plugins/%PLUGIN_ID%` through Grafana's configuration surface | Grafana administrators subject to the deployment profile |

Deep links use a tab, filter values, sort, page and optional opaque row ID. Validate them as untrusted input. Never put tokens, raw reports, credentials, revision-bound server state or remediation text in URLs. A deep link resolves against the viewer's current permissions and current snapshot. Missing or unauthorized rows show the same message.

### 2.2 Shared interaction model

1. Load a summary for the requested domain. Bind the returned revision to the visible table and detail requests. Render the header even while scans are initializing.
2. Keep the scope selector, freshness information and primary cards above the tabs. Switching tabs preserves compatible filters. Opening or closing a row leaves the cards visible and retains scroll position.
3. **Refresh view** reloads the published data. **Sync now** is a separate operator action that asks the backend to reconcile. Neither action runs a scanner. Label the latter with the current replica restriction in §9.
4. Use server-side filters and pagination. Debounce text input by 250 ms, cancel obsolete requests and discard late replies. Reset to the first page when a filter, sort or page size changes.
5. The default table has 50 rows. Offer 25, 50 and 100. Show the displayed range, total matching rows and active filters. Clear filters restores the authorized scope, not an unrestricted cluster.
6. Selection changes are reflected in accessible text and chips. Pressing Enter or Space on the expand control toggles a row. Escape closes a drawer and restores focus. Keep the previous view during a normal refresh only while the same identity and scopes remain valid.
7. Render configuration, no data, incomplete results, stale data, access denied and transient transport failures separately. A failed detail request stays local to the row unless access or revision changed.

### 2.3 Vulnerabilities

**Header.** Show cluster display name, selected namespaces, newest and oldest known scan times, unknown scan-time count, last successful sync, freshness badge and coverage. Tooltips show exact UTC times and denominators. Stale or incomplete data warnings remain visible while the user scrolls through results.

**Overview.** Show unique advisories, distinct image findings, affected images and affected workloads. A severity strip, donut and horizontal bars use image findings. The fix breakdown shows available, unavailable and unknown. The coverage strip shows analyzed container records over observed records. Keep total counts and matching counts visually distinct.

**Filters.** Namespace, workload kind, severity, fix availability, relevance and search. Clicking a severity toggles that value, with multiple selections allowed. Counts on the severity controls ignore their own severity selection and respect the other finding filters. Label the filtered total separately. Diagnostics use inventory filters only.

| Tab | Primary row and default sort | Columns and expansion |
|---|---|---|
| CVEs & advisories | One advisory, highest visible severity first, then maximum CVSS descending | ID, vendor aliases or related identifiers, severity, CVSS version/score, affected package count, fix breakdown, images, workloads, latest known scan. Expand into Overview, Packages, Images and Workloads. |
| Workloads | One workload, critical count descending | Kind/name, namespace, containers, distinct images, severity distribution, matched finding count, available fixes, association and scan state. Expand for containers, image identity, exposures and any unresolved reason. |
| Images | One verified image identity, critical count descending | Short digest with copy action, visible tags, severity and fix counts, workloads, namespaces and scan time. Expand into package findings and visible workload references. |
| Namespaces | One authorized namespace, critical count descending | Distinct advisories, image findings, affected images and workloads, fix distribution and observed coverage. Selecting a namespace applies a scope filter. |
| Diagnostics | One visible issue or scan record, most recent known time first | Status, target if safe, reason code, time and next step. Include ambiguous joins, pending, unsupported, failed and malformed observations. Unreferenced image reports are operator-only. |

The **Table** and **Charts** modes share filters and revision. Charts show all matching rows through server aggregation. For top-N bars, display the ranking unit, N and how many groups were omitted. Avoid an additive “Other” bar across overlapping groups. A chart click opens the corresponding filtered table. Unknown counts display an em dash with an explanation. The package ranking uses an installed package key. A package click selects `packageId`, an image click selects `imageId`, a workload click selects `workloadId` and a namespace click selects the namespace name, then reloads the scoped summary. A verified empty scan displays 0.

On narrow screens keep the expand action, object name and highest severity visible. Put secondary values in the drawer. Provide a text alternative for every chart. Use Grafana light and dark tokens, labeled severity badges and visible focus indicators. Color alone never communicates state.

### 2.4 Compliance

**Overview.** Show the scoped observed score, fully passed controls, failed resource–control evaluations by severity, distinct resources with failures, skipped or unscored counts and evidence completeness. The observed score is a view of the selected data. It is not a certification statement.

**Framework selector.** Render all 11 bundled cards, versioned separately. Each shows source, score, fully passed count, controls evaluated out of catalog membership, failed evaluations and data gaps. Include “All observed controls” as the default independent selection. It includes observed IDs missing from the catalog. Show catalog revision in the information panel.

| Tab | Row fields | Detail |
|---|---|---|
| Controls | Result, severity, ID, contextual name, observed compliance, passed/failed/skipped/excepted/other resources, framework membership | Definition when available, source of the name, relevant rules, paginated failing resources, documentation and safe remediation. |
| Resources | Kind, target namespace, name, API version, failed controls by severity, counts by result, scan time and evidence state | Paginated control evaluations and a selected evaluation's rule paths and reviewed guidance. Related resources must pass their own scope check. |

Selecting a framework limits membership in both tables. Namespace and kind change the score population. Search, severity and status narrow table rows only. A filter for failed rows must never turn the score into 0% simply because passing rows are hidden. The header labels which filters affect the score.

### 2.5 Settings and diagnostics

The admin panel displays the active profile ID, connection mode, operator namespace, display name, resource capabilities, policy mode, software versions when available and a per-source sync summary. Do not display filesystem paths or credential material. Show the effective settings after save. Label unsaved edits explicitly.

**Save & test** persists editable metadata and tests the saved instance through Grafana's health mechanism. A short connectivity check and a full synchronization have distinct progress states. If discovery succeeds and no results exist, show “Storage reachable. No scan records observed.” If a resource is denied, display the missing verb and resource to the operator. Do not show credentials or raw upstream errors.

## 3. Runtime and ownership

### 3.1 Components

```mermaid
flowchart TD
    K["Kubernetes aggregated API"] --> L["Inventory and object reads"]
    L --> D["Typed decoders and identity checks"]
    D --> V["Vulnerability snapshot"]
    D --> C["Compliance snapshot"]
    G["Grafana request context"] --> A["Resolve caller permissions"]
    A --> Q["Read authorized records"]
    V --> Q
    C --> Q
    Q --> F["Filter, aggregate and page"]
    F --> U["Grafana app pages"]
```

There are exactly two kinds of Kubernetes clients in the design. Background workers read inventories and source objects. An authorized health check can make bounded connectivity and discovery requests. Both use a shared rate budget. Normal API handlers receive a read-only query interface, never a Kubernetes client. The sync command can enqueue work but cannot perform it inline.

### 3.2 Instance lifecycle

- Grafana owns the Go plugin subprocess and app instances [G1]. Treat an instance as a cache boundary. Separate configuration by Grafana namespace, deployment profile, immutable cluster ID and configuration generation. A process may host multiple instances.
- `NewApp` validates deployment policy, constructs transports and stores, and schedules independent domain reconciliation. The SDK may instantiate lazily. Do not assume a process exists at Grafana boot or before the first call. The creating request must not wait for a full inventory.
- Derive worker cancellation from instance lifetime. A disconnected browser cancels only its own query. Do not retain request contexts, user objects, authorization headers or request-scoped loggers in background jobs.
- Each domain has one publisher. Domain workers share a bounded scheduler, transport and rate limiter. No two writers mutate the same object cache concurrently. An operator sync joins active work or schedules one follow-up.
- On change of cluster, profile, credentials or authorization generation, close the old read gate, discard incompatible snapshots and rebuild. Never present an old cluster's results under a new display name. Changes to a friendly label do not change resource identities.
- `Dispose` cancels new and in-flight work, wakes waiters, drains workers with a tested shutdown deadline, closes idle connections and releases references. Prevent a late publish by checking the instance generation before swapping. Do not mutate memory still held by readers.

### 3.3 Multiple replicas

Each Grafana replica keeps its own in-memory state. With `R` active copies and `I` configured instances, budget for up to `R × I` independent reconciliation loops. Use startup jitter and stagger periodic passes. Avoid global synchronization primitives or a required shared store.

Use the same cluster ID, catalog, settings, policy generation and release on all replicas. Content-derived revisions permit identical replicas to serve the same page set. Different revisions are handled by §11. For busy clusters, prefer session affinity during navigation. A local sync request accelerates only the accepting instance. Scheduled reconciliation remains the mechanism for eventual convergence across replicas.

The product targets one administrative trust domain. A shared Go process has access to each configured credential available to it. Where strong isolation of security data or credentials is required, use separate deployments and restricted credentials.

## 4. Security and configuration

### 4.1 Trust boundaries

Kubernetes authorizes the collector identity. Grafana authenticates the person using the app. A service account that can read a report does not imply the viewer may see that report. The backend must enforce both boundaries. RPC process separation alone provides no operating system sandbox [G1, K2, K3].

| Authority | Owns | Must never trust |
|---|---|---|
| Deployment operator | Cluster identity, allowed Grafana organization, credential mount, maximum authorized namespaces, allowed actions, hard limits, egress rules | Browser paths, arbitrary cluster URLs, user-supplied identity headers |
| Grafana organization admin | Enabled app and labels within the assigned profile, save and test, authorized sync | A setting that increases the server-side security ceiling |
| Application backend | Trusted Grafana request context, policy resolution, redaction, per-request projection and access checks | URL scope as a grant, tenant-controlled annotations as proof of resource ownership |
| Kubescape producers | Evidence in scan objects and summary-to-report references | HTML, shell fragments, secret values or references outside the configured API resources |

### 4.2 Connection configuration

A deployment-owned, read-only profile is bound to the provisioned Grafana namespace and app ID. Load it from a fixed operator-controlled location or equivalent launch configuration. Use the same profile on every replica. Only a friendly display name and bounded UI preferences need to be writable from Grafana `jsonData`. A provisioned profile ID is a selector within the organization's allowed set. Changing `jsonData` cannot create a profile.

| Setting | Source | Default and validation |
|---|---|---|
| `profileId`, `clusterId` | Deployment | Required stable identifiers. Neither is derived from a tag, context nickname or cluster display name. |
| `kubeContextNamespace` | Deployment | Exact trusted Grafana context namespace. An empty value denies access. A legacy OrgID adapter needs an explicit compatibility test. |
| `connectionMode` | Deployment | `in-cluster` or `mounted-kubeconfig`. Explicit `dev-local` belongs only in an isolated development build. |
| `kubescapeNamespace` | Deployment | Default `kubescape`. Used for report lookup, never as the target namespace of every record. |
| `credentialProfile` | Deployment | Fixed mount and context under an allowed root. Never resolved from a query parameter or browser-supplied path. |
| `clusterName` | Grafana setting | Optional plain-text display label up to 80 characters. Fall back to the configured cluster ID. |
| `policyGeneration`, `bindings` | Deployment | Required. Deny missing or invalid bindings. The policy generation changes on any authorization change. |
| `sync`, `limits` | Deployment | Validate against §9 before starting workers. Invalid settings produce sanitized configuration errors. |
| `evidenceMode` | Deployment | `sanitized` by default or `disabled`. Disabled mode keeps compliance summaries and catalog guidance available. |

**In-cluster mode.** Use the dedicated read-only service account and trusted in-cluster configuration. Preserve projected token rotation. Restrict Grafana pod access because the backend shares the pod's security context. Never borrow the Kubescape operator identity.

**Mounted mode.** Resolve one preapproved context and API origin. Use verified HTTPS and trusted CA material. Reject unsupported authentication plugins, `exec`, impersonation fields, configured proxy redirects, insecure TLS, unapproved destinations and file references outside the designated mount. Validate resolved paths without breaking legitimate rotating secret volumes. Allow only the documented authentication mechanisms tested by the deployment. Reload credentials on rotation or recreate the instance. Never fall through to a workstation account.

**Production exclusions.** Raw kubeconfig upload, arbitrary path entry and automatic `KUBECONFIG` or home-directory discovery are removed from the first release. Reject legacy connection settings that request them. Provide migration instructions instead of silently choosing another cluster. Do not copy disabled secrets into logs, DTOs or incident exports. In development, require an explicit operator-selected local context and use a read-only identity.

### 4.3 Caller identity and grants

For SDK `v0.303.3`, `CallResourceRequest.PluginContext` carries a namespace and a nullable `User`. The HTTP adapter makes them available through `backend.PluginConfigFromContext` and `backend.UserFromContext`. The user structure contains login, name, email and role. It has no team list or immutable user ID [G2–G4].

1. Check the trusted context namespace and app ID against the provisioned profile. Require a real user for all application resources. Reject missing users, anonymous access and unknown service identities. Grafana-initiated health requests may be userless, so return a minimal health result through the SDK only.
2. Default to an explicitly provisioned organization `Admin` binding in the trusted namespace. All other roles have no grants until configured. Do not confuse organization admin with a global Grafana server admin.
3. For scoped reads, support explicitly bound organization roles with fixed namespace sets **only** where the organization owner intends every member with that role to receive that exact access. Match exact roles, with no implicit inheritance. Never parse caller-supplied team names. A deployment that needs per-team grants must connect an independently verified policy resolver or Grafana access-control integration and pass the same tests. Reject unsupported `authorizedGroups` configuration.
4. Calculate `effectiveNamespaces = deploymentCeiling ∩ grantedNamespaces ∩ requestedNamespaces`. Omitting the request filter uses the full authorized set. An explicit unauthorized namespace results in a generic 403, regardless of whether that namespace exists. Cluster-scoped resources require a separate grant. Empty scope never means all.
5. Produce a typed, immutable `Scope` with actions, cluster eligibility, visible namespaces and policy generation. No query may construct a default unrestricted scope. Validate access again before serving a cached projection or a long-running result. Invalidate sensitive UI state on account, organization, policy or permission changes.

| Capability | Scoped reader | Cluster reader | Operator |
|---|---|---|---|
| Lists, counts, filters, charts, evidence | Granted targets | All granted targets | Same as granted read scope |
| In-scope diagnostic records | Yes | Yes | Yes |
| Cluster-scoped compliance resources | No | Explicit grant | Explicit grant |
| Unattributed records, orphan inventory, raw sync statistics | No | No | Explicit unrestricted operational grant |
| `GET /status`, `GET /sync`, `POST /sync` | No | No | Yes, for an unrestricted profile |
| Change credential source or grant ceiling via plugin | No | No | No |

A cluster reader can be granted all target namespaces while remaining unable to trigger extra reads. Keep global operations separate from read access. Grafana page visibility and app permissions complement backend checks [G5].

### 4.4 Data isolation rules

Start with authorized **target workloads and resources**, then follow their verified associations. Only then derive visible image identities, tags, packages, counts, aliases, names, CVSS maxima, fix versions, related objects, warning samples and timestamps. Do not aggregate all findings and filter the resulting rows.

- A report stored in `kubescape` may concern a resource in `payments`. Validate the target identity from trusted producer fields. In case of conflicting tenancy evidence quarantine the record. Do not grant access based on a label in an arbitrary object.
- A shared digest can appear in both `payments` and `orders`. The payments reader can see shared package evidence legitimately associated with payments. That reader cannot see the orders workload, private alias tags, findings unique to an orders-only report, exception metadata or a count of the hidden relationships.
- Reference traversal is confined to the configured resource types and report locations. Never construct an arbitrary Kubernetes request from a reference or follow a URI from a report. Grant no cluster access to unrelated Grafana organizations.
- Derive filter values and diagnostic totals from the same authorized projection. IDs are locators, not capabilities. Use the same 404 body for missing and out-of-scope detail IDs. Avoid global index counts, global revision sequences and upstream error strings in scoped data.
- Accept applications with shared collectors only when the scan producer and permissions on its result objects are trustworthy. If tenants can write authoritative scan evidence, segregate sources or disable shared visibility.

### 4.5 Content and transport safety

Render text as text. Permit only approved HTTPS documentation destinations. Open external links with `noopener noreferrer`. No HTML rendering, auto-fetching, inline execution or automatic remediation. Enforce an allowlist of safe output fields during ingestion.

Drop raw Kubernetes objects, environment values, rule inputs, package metadata blobs, free-form status information and arbitrary command strings. Permit copied remediation only for reviewed catalog text or commands generated from a reviewed template with validated safe parameters. Safe paths may identify a field, never its secret contents. A raw `fixPathValue` or `fixCommand` is not a trusted instruction. If the sanitizer cannot prove a field safe, omit it and show “Details withheld.” Apply the same rule to errors, traces, telemetry and log attributes.

Set `Cache-Control: no-store` and JSON content type on resource responses. Preserve Grafana authentication and CSRF controls. The sync mutation accepts a same-origin authorized POST with an empty JSON object. No credential forwarding to scan report links. Rate-limit actions, reject oversized bodies and malformed URIs, and keep an audit record of configuration, sync and denial events without raw parameters.

## 5. Kubescape data contract

### 5.1 Source of truth

Use Kubernetes discovery for `spdx.softwarecomposition.kubescape.io/v1beta1`. These resources are served by an aggregated API. Avoid assuming that a CRD object exists for every resource. Read via the Kubernetes API server with normal Kubernetes authorization. Discovery determines names and scope. On an unexpected scope, stop the affected adapter and report incompatibility.

| Short name | Resource and expected scope | Use and retrieval |
|---|---|---|
| VMS | `vulnerabilitymanifestsummaries` · namespaced | Required for vulnerability observations. Inventory metadata and GET changed summaries. One container observation candidate per summary. |
| VM | `vulnerabilitymanifests` · namespaced | Required for verified image findings. Inventory metadata. GET referenced new or changed reports. Do not fetch every orphan payload. |
| WCSS | `workloadconfigurationscansummaries` · namespaced | Required for compliance. GET changed summaries. The control map supplies primary evaluation evidence. |
| WCS | `workloadconfigurationscans` · namespaced | Sanitized detail enrichment. Background GET only for referenced changed objects, primarily failing evaluations. Transparent degradation if disabled or denied. |
| VS | `vulnerabilitysummaries` · namespaced | Optional reconciliation check. Never add its counts to VM findings. Disabled in the base profile. |
| CSS | `configurationscansummaries` · cluster-scoped in the supplied environment | Optional presence and reference check. Never distribute global aggregates to a restricted viewer. Disabled in the base profile. |

No `SBOMSyft`, namespace inventory, registry API or node inventory is required. Report the two primary domains independently. A missing optional resource never empties a working primary view.

### 5.2 Pinned schema and decoder rules

The adapter targets Kubescape Storage `v0.0.451` [S1–S5]. Use these JSON paths and the user-supplied captures as test inputs. A field's Go name or protobuf field name may differ from its JSON representation.

| Object | JSON location | Normalization rule |
|---|---|---|
| All | `metadata.{uid,resourceVersion,namespace,name,creationTimestamp,deletionTimestamp}` | Envelope identity, inventory version and lifecycle only. A scan object UID is not the workload UID. |
| Summary | `metadata.labels["kubescape.io/workload-…"]` | Read kind, name, namespace, container name, API group and version. Retain the target independently of the object storage location. |
| Summary and report | `metadata.annotations["kubescape.io/…"]` | Read image-id, image-tag, status, timestamp, wlid, scan-id and tool-version where present. Use the full annotation for digests. A shortened label is insufficient. |
| VMS | `spec.vulnerabilitiesRef.all.{kind,namespace,name}` | Exact candidate for the full image report. Accept only the known singular kind or plural resource form. |
| VMS | `spec.vulnerabilitiesRef.relevant.{kind,namespace,name}` | A distinct workload-relevant report. Empty references mean no usable relevance evidence. |
| VMS | `spec.severities.<bucket>.{all,relevant}` | Cross-check and diagnostics. An omitted or zero relevant counter does not establish that runtime coverage was enabled. |
| VM | `spec.metadata.{withRelevancy,report.createdAt,tool}` | Preserve producer mode, time and tool provenance. Never add relevant reports to the all-findings set. |
| VM | `spec.payload.matches[].artifact` | Name, version, type, PURL and permitted locations. Ignore unbounded metadata and unrelated fields. |
| VM | `spec.payload.matches[].vulnerability` | Inline ID, namespace, severity, description, data source, URLs, CVSS, fix state and versions. Preserve provider context. |
| VM | `spec.payload.matches[].relatedVulnerabilities` | Related references are searchable. They are not automatically aliases. |
| VM | `spec.payload.ignoredMatches[]` | Match fields are inline beside `appliedIgnoreRules` in the pinned JSON type. Separate ignored evidence and protect exception provenance. |
| WCSS | `spec.controls[controlID].{controlID,severity,status}` | Read nested `severity.severity`, `severity.scoreFactor`, `status.status` and `status.subStatus`. Reject key/ID conflicts. Preserve unknown statuses. |
| WCS | `spec.controls[id].rules[].paths[]` | Extract permitted failed paths, safe fix paths and approved guidance. Discard unsanitized values and commands. |
| WCS | `spec.metadata.report.createdAt`, `spec.relatedObjects` | Use optional report creation time. Authorize each related target separately. |
| CSS | `spec.summaryRef[]`, `spec.severities` | Optional diagnostics. These fields cannot prove that a particular framework scan ran. |

Treat absent, explicitly empty and invalid evidence differently. A successful zero-match scan must have a recognized completed report shape, such as a well-formed full payload with an empty matches array. A metadata-only list element, absent spec, unsupported schema, truncated response or undecodable payload cannot establish zero. Support a producer's `null` empty-list encoding only after a fixture proves completion through independent fields.

Decode the selected JSON fields directly from a bounded response stream. Iterate the large matches array one element at a time. Avoid a full dynamic object plus a second converted Go structure. Validate the whole response before committing its normalized contribution. Ignore added fields, reject incompatible types for required fields, cap string sizes and never silently truncate a key used for identity or a match set used for totals.

### 5.3 Storage behavior that affects correctness

The pinned file store includes a reduced metadata path and a full-spec path. Its list metadata can carry the **maximum object version in a page**, or a fallback when no usable version exists [S4, S5]. Consequently:

- Compare opaque UID and version **per object** for equality. Do not infer a complete inventory from an unchanged list-level resource version, compare numeric versions across resources, or skip continuation pages.
- A page of 100 objects can keep its maximum at `90` while a different object changes from `5` to `6`. The changed object still requires processing.
- Use ordinary bounded LIST and GET semantics by default. Storage's special `fullSpec` value is an implementation extension. Exclude it from the standard synchronization path. A full-payload list would defeat the memory and incremental-read design.
- Keep a compatibility record for every resource type and deployment. Verify UID behavior, updates, omissions, pagination, list/GET agreement and deletion before enabling the verified version fast path. Versioned source alone does not establish what a deployed server or proxy returns.

## 6. Identity and association

### 6.1 Canonical keys

Internally use typed composite keys with explicit component boundaries. The cluster ID prefixes every identity. Never key by display names alone. For URLs use deterministic, path-safe opaque IDs with collision checks. Do not expose a registry credential, raw path or serialized source record as an ID.

| Entity | Key and important distinctions |
|---|---|
| Stored object | Cluster, group, version, resource, storage namespace and name. UID distinguishes object incarnations. Version is a change token. |
| Target resource | Cluster, API group, kind, target namespace or explicit cluster scope, name, plus target UID when known. API version is display metadata. Never split the same UID solely because an API version changed. |
| Workload | Target resource key. Prefer a validated workload identifier. A missing target UID limits the ability to identify recreation. Never substitute the summary UID. |
| Container | Workload, container class when provided, and container name. Preserve separate bindings for simultaneous image digests observed during a rollout. |
| Observation | Container plus verified image digest or provisional summary identity. Deduplicate equivalent replicas of one binding. Retain conflicting evidence as ambiguous. |
| Image | Verified immutable content digest including algorithm, with compatible digest type and platform context. An OCI index digest, platform manifest digest and image config digest must not be blindly equated. |
| Advisory | Normalized primary CVE ID when applicable. Otherwise namespace the primary source ID by provider where needed. Related references remain searchable and do not collapse independent advisories. |
| Package | Valid normalized versioned PURL with relevant qualifiers. Fallback to package type, name, installed version and distro context. Multiple installed locations alone do not create new package variants. |
| Image finding | Image identity, advisory identity and installed package identity. Keep source-specific values and locations as evidence, not new findings. |
| Exposure | A container on a target workload bound to one image finding. Runtime relevance and workload exceptions belong here. |
| Evaluation | One target resource and control ID in the selected current observation. Multiple rule violations do not multiply the failed evaluation count. |
| Framework | Exact catalog ID and revision. Distinct CIS versions remain separate. |

If an identifier is incomplete, retain a diagnostic with the reason. If installed package identity is not stable enough to deduplicate, mark that report partial and exclude the ambiguous entries from verified counts. Report the omission count. Never merge unrelated unknowns into one invented key.

### 6.2 Resolving a container to a report

1. Validate workload identity, target namespace and source provenance. Separate an unsupported or failed scan from an unresolved reference. Never use a user-supplied namespace to repair a missing target.
2. Read `spec.vulnerabilitiesRef.all`. Search the exact approved kind, namespace and name first. On the observed namespace discrepancy, try the same name in the configured operator namespace. Require corroboration by matching immutable image identity or a verified same-scan binding. A conflict with an explicit digest is a hard rejection.
3. If there is no usable reference, consider a unique full report matching the exact compatible digest. If several reports qualify, prefer a matching verified scan ID. Never use a filtered relevance report as the complete image report.
4. A matching scan identifier can disambiguate a report but cannot override a digest conflict. A verified full report may supply a missing digest when the reference and scan provenance agree. Repository plus tag or a generated object-name slug alone cannot authorize an association.
5. For otherwise equivalent candidates of the same image and producer mode, select the most recent trustworthy report time within the same binding. Collapse equivalent duplicates. If different payloads remain equally plausible, mark `ambiguous_report`. Never union old and new copies of one report.
6. Only verified bindings enter image findings. Preserve unresolved observations with `findingCount: null` and a reason. Keep unreferenced report metadata for operator diagnostics. Exclude orphans from all active-view totals. Here “active” means referenced by a current summary in the snapshot.
7. For workload-specific relevance, resolve `relevant` independently and require compatible scan evidence. A failed relevance lookup leaves `inUse` unknown without invalidating the full image report.

If the same digest has different reports for different workloads, carry the contributing source and exposure through authorization. Deduplicate the resulting visible findings **after** scope selection. A correction, suppression or new fix version in another workload must not overwrite the visible evidence indiscriminately.

### 6.3 Compliance evidence joins

Use WCSS as the evaluation authority. Select a current summary per resource incarnation. Correlate a WCS by trusted resource identity, corresponding object reference or verified storage name, and matching scan generation where available. Equal storage names alone do not prove equal generations. If timing or scan identifiers conflict, withhold that detail and keep the summary result. When evidence cannot be tied to the same observation, provide catalog guidance only.

Preserve late-arriving or missing details as `pending`, `unavailable`, `withheld`, `disabled` or `ready`. Never carry remediation from a previous target incarnation into a replacement object.

## 7. Vulnerability calculations

### 7.1 Counting model

Let `E` be the set of verified, visible container–finding associations after applicable filters. Keep this as a logical relation. The implementation can traverse image and container indexes without allocating every combination.

| Metric | Definition | Example of what does not increase it |
|---|---|---|
| `uniqueAdvisories` | Distinct advisory keys in E | A second affected package for the same advisory |
| `packageVariants` | Distinct advisory and installed package pairs in E | The same package on a second image |
| `imageFindings` | Distinct image finding keys in E | Additional consumers of the same image |
| `exposures` | Distinct container and finding pairs in E | Duplicate scan records for the same binding |
| `affectedImages` | Distinct verified image identities in E | Several tags for one digest |
| `affectedWorkloads` | Distinct target workload identities in E | Several affected containers in one Deployment |
| `severity` | One normalized severity per distinct image finding in E | Multiple provider records for that same finding |
| `fixes` | One of available, unavailable or unknown per distinct image finding in E | Multiple proposed fixed versions |

All totals count visible data only. Namespace totals can overlap on image findings. Recompute the union for the cluster total. Do not sum namespace rows, workload findings or severity counters on the summaries. The total on an advisory table is the number of advisory rows. The donut counts image findings. Explain the two units in the UI.

**Invariants for a complete measured set**

- `sum(severity buckets) = imageFindings = available + unavailable + unknown`.
- `uniqueAdvisories ≤ packageVariants ≤ imageFindings ≤ exposures` when the set consists solely of verified bindings.
- If no record can be analyzed, totals are unavailable. If some records are analyzable, present the known counts with the observed denominator and omissions. Do not imply the remaining population is clean.
- An analyzed image with zero findings is part of the image inventory and coverage, even though it does not contribute to `affectedImages`.

### 7.2 Severity, CVSS and remediation

**Severity order.** `Critical > High > Medium > Low > Negligible > Unknown`. Match recognized values case-insensitively. Record unknown values for compatibility diagnostics without exposing arbitrary source strings. When visible evidence for a key disagrees, select the highest recognized severity, count the key once and flag disagreement. An advisory row displays its highest visible finding severity. Never infer severity from a fix state.

**CVSS.** Read finite `metrics.baseScore` values in [0, 10]. Zero is valid. Display the highest visible value with its own version and vector. Resolve exact ties by supported version precedence, then stable source key. Preserve the source and version together. No score yields null, sorted last. Explain that taking a maximum across versions is a display rule. It is not EPSS, known exploitation or a risk model.

**Fix evidence.** Normalize each visible package finding before counting. A recognized `fixed` state or credible non-empty upstream fixed-version list with no contradictory state means available. Explicit `not-fixed` or `wont-fix` with no contradictory evidence means unavailable in that feed. Missing, unsupported or contradictory evidence yields unknown and a diagnostic where appropriate. Preserve original structured states and deduplicated version strings on the finding detail. Never use lexicographic sorting to prescribe the earliest safe version. A published fix does not mean the installed package has been upgraded.

A CVE can be fixable for only some packages. Display the three counts on its parent row. Filtering for `fixable=true` retains matching findings first, then derives affected workloads, images and packages. An advisory with mixed results must not cause unrelated package rows to pass the same filter.

**Related identifiers.** Keep the primary source identity. Add aliases only for verified one-to-one equivalences with provenance. The default pinned adapter does not treat the Grype `relatedVulnerabilities` array as an equivalence table. Searching a related ID may match several parent rows. The parent count remains auditable.

### 7.3 Runtime relevance and exceptions

- `inUse` is nullable **per exposure**. For the supplied installation it is null. A positive workload-specific finding from a verified relevant report means relevant under that producer's observation. Use false only where complete, applicable source evidence explicitly supports the negative classification. Do not label it “safe.”
- A relevant match never creates an additional full image finding. A missing relevant report and an empty unsupported scan both leave the relevance state unknown.
- Ingest the producer's active `matches` as the default visible set. Keep `ignoredMatches` outside active counts and distinguish “ignored by source” from a global decision. For a workload-specific, explicitly proven exception, suppress only that exposure. If the source has already removed a finding, do not reconstruct it as active on an unrelated workload.
- If scope cannot be recovered, report the limitation. A count of ignored records is not a count of approved company exceptions. Do not expose free-form justification or exception identifiers outside their authorized scope.
- `exploitable` and EPSS remain null in the pinned baseline unless an explicitly supported input with defined provenance exists. Never substitute CVSS exploitability subscore for observed exploitation.

### 7.4 Golden vulnerability example

A and B represent two distinct image digests. The same image A runs in two namespaces. The rows below represent associations after matching, before deduplication.

| Namespace | Workload / container | Image | Advisory | Package | Severity | Fix |
|---|---|---|---|---|---|---|
| shop | frontend / web | A | ADV-1 | openssl 1.0 | Critical | Available |
| edge | gateway / proxy | A | ADV-1 | openssl 1.0 | Critical | Available |
| shop | backend / api | B | ADV-1 | openssl 1.1 | High | Unknown |
| shop | frontend / web | A | ADV-2 | zlib 1.0 | Medium | Unavailable |
| edge | gateway / proxy | A | ADV-2 | zlib 1.0 | Medium | Unavailable |

| Visible set | Advisories | Variants | Findings | Exposures | Images | Workloads |
|---|---:|---:|---:|---:|---:|---:|
| Both namespaces | 2 | 3 | 3 | 5 | 2 | 3 |
| shop only | 2 | 3 | 3 | 3 | 2 | 2 |
| edge only | 2 | 2 | 2 | 2 | 1 | 1 |
| Both, fix available | 1 | 1 | 1 | 2 | 1 | 2 |
| Both, only High | 1 | 1 | 1 | 1 | 1 | 1 |

The unrestricted result has one Critical, one High and one Medium finding. Each fix bucket has one finding. If only gateway's ADV-1 exposure is excepted, the unrestricted view still has three image findings but four exposures. The edge-only view then contains ADV-2 alone. A hidden workload must never reappear in the parent row, image tags or detail count.

## 8. Compliance calculations

### 8.1 Two questions, two scores

The shipped cards answer **“How many visible evaluations passed, averaged equally by observed control?”** They use `scoreSource=catalog-reconstructed` for catalog membership and `scoreSource=observed-controls` for the all-observed view. Label the primary value **Observed compliance** and show the number of scored controls. This value is defined by this product.

A different question is **“What score did Kubescape publish for that exact framework run?”** The baseline resources lack sufficient proof for that claim. Reserve `upstreamComplianceScore` for a trustworthy, directly reported score whose scope, framework version and run match the requested population. Its baseline value is null. A namespace filter must never reuse an unrestricted framework score.

The distinction matters in the pinned versions. Kubescape `v4.0.23` references `opa-utils v0.0.322` [C1]. Its scoring routine gives a passed control 100, otherwise divides passed resource IDs by the total length of its resource-ID list, or returns zero with no IDs. That list length includes skipped and other entries when present. Its framework calculation divides by the number of control summaries provided to it [C2–C4]. The final result depends on how that report was assembled. A map of namespaced resource scans cannot reliably reconstruct all inputs.

### 8.2 Evaluation and resource states

Keep one current record per resource and control. Preserve the raw enum and structured substatus internally. Map known results to `passed`, `failed`, `skipped`, `excepted` or `other`. Missing membership is absence of evidence. A failed rule covered by an explicitly recognized exception may produce an excepted evaluation only if the producer establishes that status for the evaluation. Unknown substatus must not turn a failure into a pass.

For a control over resources, or a resource over selected controls, use this precedence:

| Condition in the selected evaluation set | Result |
|---|---|
| At least one failure | `failed` |
| No failure and one or more unknown or conflicting results | `indeterminate` |
| No failure or unknown and at least one pass | `passed` over evaluated records, with skipped and excepted counts visible |
| Only exceptions, optionally with skips | `excepted` |
| Only skips | `skipped` |
| No applicable observed result | `no_data` |

A resource with one failure and ten failing paths contributes one failed evaluation and one distinct failed resource. A resource failing three controls contributes three evaluations and one failed resource. Multiple framework memberships cannot increase the unrestricted total.

### 8.3 Deterministic reconstruction

For control `c` compute `P_c` passed and `F_c` failed distinct resources in scope. Count skips, exceptions and other results separately.

```text
evaluated(c) = P_c + F_c
score(c)     = 100 × P_c / evaluated(c)                 if evaluated(c) > 0
             = null                                     otherwise

E            = selected control IDs with evaluated(c) > 0
observedScore = sum(score(c) for c in E) / size(E)      if E is nonempty
              = null                                    otherwise

fullyPassedPercent = 100 × count(c in E where F_c = 0) / size(E)
                   = null                               when E is empty
```

“Fully passed” here refers to evaluated rows only. Surface unresolved or skipped rows alongside the percentage. Compute from integer counts, average unrounded per-control fractions, and round once at the output boundary to at most two decimal places. Count complete passes from integers, never a rounded 100. Do not weight by the number of resources or `scoreFactor`.

Report distinct `catalogControls`, `observedControls`, `evaluatedControls`, `fullyPassedControls`, `failedControls`, `skippedOnlyControls`, `noDataControls`, `unscoredControls`, `failedEvaluations` and `failedResources`. Unscored includes every selected control without a pass/fail denominator. Skipped-only and no-data are subsets. Count evidence state once per failed resource–control pair. The five evidence counts must sum to the number of failed evaluations when scores are available. The control coverage fraction uses evaluated IDs divided by catalog membership. For All observed, show a count and no catalog denominator. A framework with no scored controls displays “No evaluated controls” even if all catalog entries are present as skipped.

Failed-evaluation severity cards count each visible failed pair once using that evaluation's severity. A control row can display the highest known severity across its visible evaluations. Missing severity contributes to Unknown. Do not substitute aggregate severity counters from WCSS when the user has narrowed membership.

### 8.4 Worked scoring examples

| Control | Passed | Failed | Skipped | Observed score |
|---|---:|---:|---:|---:|
| C-0001 | 99 | 1 | 0 | 99% |
| C-0002 | 98 | 2 | 0 | 98% |
| C-0003 | 97 | 3 | 0 | 97% |
| C-0004 | 100 | 0 | 0 | 100% |
| C-0005 | 0 | 0 | 30 | N/A |
| C-0006, absent | 0 | 0 | 0 | N/A |

The observed score is 98.5%. Fully passed is 1 of 4, or 25%. Three controls fail. There are six failed evaluations. The number of distinct failing resources cannot be recovered from this table alone. Four of six catalog controls are evaluated, five observed, one skipped-only and one absent.

**Divergence test.** A non-passed control with eight passed, two failed and two skipped IDs in its actual upstream list scores 66.67% under the pinned upstream arithmetic. Its observed score is 80%. A passed control with no resource IDs scores 100% upstream while the observation-only formula produces null. Both differences must be explained by tests. A test that checks only the four simple controls is insufficient.

### 8.5 Framework catalog

Embed a deterministic catalog generated from `kubescape/regolibrary` at commit `87c3605d0c85901a734eb5ae43152c85bcaf4ecb` [C5]. Use `activeControls[].controlID` as membership. Keep the framework-specific `patch.name` and approved guidance where present. Never overwrite another framework's definition for the same ID.

| ID | Display | Distinct members |
|---|---|---:|
| `allcontrols` | AllControls | 294 |
| `armobest` | ArmoBest | 41 |
| `cis-v1.10.0` | CIS v1.10.0 | 129 |
| `cis-v1.12.0` | CIS v1.12.0 | 131 |
| `mitre` | MITRE | 57 |
| `nsaframework` | NSA | 26 |
| `security` | Security | 37 |
| `soc2` | SOC2 | 7 |
| `devopsbest` | DevOpsBest | 25 |
| `ism` | ISM | 15 |
| `agent-runtime-hardening` | AgentRuntimeHardening | 10 |

The union contains **295 distinct IDs**. `C-0327` belongs to `agent-runtime-hardening` and is absent from `allcontrols` at this revision. Therefore the AllControls card, the union of catalog IDs and the All observed view are three distinct sets. Compute unmapped IDs against the union. An observed unknown ID stays visible in All observed and diagnostics.

The generator accepts an explicit source revision and allowlist of files, validates duplicate IDs and required fields, orders keys and memberships deterministically and records the source path, revision, generator version and reviewed metadata. Keep generation time fixed for identical input or outside the deterministic payload. No startup downloads. A catalog update requires a membership diff, fixture updates, content and license review and a new release. Preserve the previous catalog for rollback.

## 9. Reconciliation and publication

### 9.1 Scheduling defaults

Start a pass when the instance becomes active. Stagger subsequent passes with ±10% jitter. Coalesce missed ticks. Preserve fairness between domains and finish base inventories before optional enrichment.

| Work | Initial cadence | Retrieval policy |
|---|---:|---|
| VMS | 60 s | LIST metadata, GET new or changed observations |
| VM | 120 s | LIST metadata, GET newly referenced or changed full reports and verified relevance reports |
| WCSS | 120 s | LIST metadata, GET new or changed summaries |
| WCS | 120 s when enabled | LIST metadata, enqueue new or changed evidence for visible failures within the deployment ceiling, independent of user traffic |
| VS and CSS | 5 min when enabled | Diagnostic comparison only |
| Discovery | On initialization, recovery and every 15 min | Check the target API group, served resources and scope |
| Verification sweep | Per capability profile | Rolling revalidation only where per-object version evidence is unreliable or a configured audit is due |

A changed summary may reference a previously unneeded manifest with unchanged metadata. Treat a new reference as required work even when its object version is unchanged. For missing references, queue a bounded background inventory refresh. Never take a URL or arbitrary object path from the browser.

### 9.2 Bounds and admission

The following starting values are per app instance unless otherwise specified. Operators should tune them with the medium profile. Use one explicit token bucket across discovery, LISTs, GETs, retries and enrichment. Additional client construction must not multiply that budget.

| Limit | Initial value | Behavior at the limit |
|---|---:|---|
| Kubernetes request rate and burst | 10 requests/s, burst 20 | Wait with context. Do not set 50/100 without an upstream load test. |
| Active GET workers | 4 total, at most 2 large reports and 1 enrichment read | Keep a bounded queue. Core work takes precedence. |
| LIST page | 200 items | Follow opaque continuation tokens. Cap total objects, bytes and time independently. |
| Decoded bytes | 16 MiB per list page, 32 MiB per object, 64 MiB total concurrent decode reservation | Bound the decompressed stream and allocations. Quarantine oversized objects. A failed page invalidates the inventory attempt. |
| Inventory cardinality | 20,000 objects per source by default | Reject an incomplete inventory, keep the last safe view and alert. Never evict arbitrary current rows to fit. |
| Request deadlines | Health 5 s, LIST page 15 s, GET 30 s | Include token waits in the job budget. No unbounded retries. |
| Pass budgets | Initial 10 min, regular 3 min, enrichment slices 30 s | Retain verified staged work for retry. Never publish an incomplete traversal as an authoritative inventory. |
| Retry policy | 2 retries after first attempt for transient failures | Honor `Retry-After` within budget. Use exponential backoff with jitter and cap prolonged recovery at 5 min. |
| Operator sync | One active run, at most one queued follow-up, 60 s cooldown | Coalesce duplicates. Rate-limit out-of-window requests. Never force a full refetch via a user action. |

These bounds cover independent axes. A stream-size limit alone does not constrain Go heap growth. Enforce normalization limits, cancellation points and deployment memory headroom. A full workload-sized change may require several passes. Prefer progressive coverage with explicit incompleteness over repeated cold-start starvation.

### 9.3 Source inventory algorithm

Maintain a private writer-owned entry per object key. Track `desiredUID/RV` separately from `loadedUID/RV`, a compact metadata fingerprint, reference dependency keys, last verified time, current failure and last normalized contribution. A failed GET must never advance the loaded version.

1. **Enumerate.** For a due source, walk every page with unchanged selectors and limits. Keep the candidate inventory separate until the final empty continuation token. Continue past empty pages with a nonempty token. Reject loops, duplicate keys with incompatible versions, malformed pages and expired continuations. On 410 abandon the walk and restart from page one within budget [K1].
2. **Diff.** Compare per-object UID, version, relevant metadata and decoder generation. Detect new/changed/recreated/deleting keys and removed references. Invalidate dependent joins even if only an edge changed. Treat a changed UID under the same name as a full replacement.
3. **Plan.** Deduplicate GET work by object key and requested generation. Include previous failures, unresolved dependencies and due verification reads. Avoid payload GETs for unrelated orphan reports. If a normal LIST happens to contain full objects, the baseline still uses the typed GET path unless that deployment has separately verified safe reuse.
4. **Read and verify.** Check returned kind, namespace, name, UID, version and supported schema against the intended object. A different UID or version signals a race. Discard the mismatched payload, mark the reference unresolved and re-inventory. A 404 after LIST invalidates that binding for the candidate. Confirm actual deletion through the next complete inventory.
5. **Normalize.** Decode an entire object into a temporary contribution. Validate bounds and association evidence, retain only permitted fields and release raw bytes. Commit the contribution only if its version and dependencies remain current. Track rejected or unavailable records explicitly.
6. **Reconcile removals.** Only a completed inventory for the same resource and scope can establish absence. Drop removed associations and all dependent projected data. Across an incomplete walk, retain the previous known inventory without inferring mass deletion. A positively identified recreation must never inherit the old object's contribution.
7. **Build.** Create the next domain snapshot privately from the complete inventory, reused valid entries, new successful contributions and explicit gaps. A previously valid payload known to have changed but now unreadable cannot count as a current result. Validate invariants and indexes before publishing.
8. **Publish.** Atomically swap a valid snapshot. A pass with individual GET failures may publish a coherent partial view with unknown records. An incomplete required LIST, invalid index or canceled build cannot replace the last usable view. If every required payload failed, preserve a permissible last-good snapshot with a stale warning or return unavailable. Authorization failures override this rule.
9. **Retry.** Keep failed and unverified keys pending. Advance successful inventory and full-sync timestamps according to §10. An unchanged verified pass advances freshness without changing the content revision.

A snapshot is a consistent application view over observations made at different times. It does not assert a Kubernetes-wide point-in-time transaction. Keep source observation times and scan IDs. Delay any join that cannot be verified across those observations.

### 9.4 Version compatibility

Before enabling the normal fast path, exercise create, spec-only update, metadata update, deletion, recreation and rescan for each supported resource type on the test deployment. Confirm that reduced LIST and GET expose matching object identifiers and change tokens. A change to the producer, storage version or decoding mode invalidates the compatibility record until retested.

- **Verified versions.** Reuse unchanged loaded objects. A clean steady-state pass with no pending dependencies, failures or verification reads performs zero object GETs. It still performs metadata LISTs.
- **Unverified or unreliable versions.** Use UID, producer scan ID, available checksum, timestamp and binding metadata as change hints. Assign each referenced object a rolling revalidation deadline, initially 15 minutes. Spread GETs across the window. An unchanged hint cannot guarantee an unchanged payload. If a deadline is missed, mark the corresponding evidence stale and expose the verification backlog.
- **Schema mismatch.** Unknown optional fields are tolerated. If mandatory fields change shape, flag the affected source, decline unsupported interpretations and preserve correct unaffected views.

### 9.5 Evidence without request-time cluster access

Publish WCSS results as soon as the compliance inventory is usable. Queue only eligible WCS objects for failing controls. Permit an evidence-only update to publish a new compliance revision after a bounded batch. Keep the visible resource count independent of evidence availability. An already opened drawer can show summary information and an evidence state while waiting. The client may refetch the current published summary after a delay. A client cannot enqueue a particular WCS.

If the WCS source becomes forbidden, purge cached evidence and withdraw any stale copy of it. Continue to show authorized WCSS results and catalog guidance. Evidence joins must be revalidated if either side changes. A delayed fetch for an old failed control cannot attach a fix to a replacement resource.

### 9.6 Store implementation

Use a single writer per domain, bounded decoders and read-only immutable snapshots. Keep a versioned object cache for ingestion and compact indexes for queries. A published snapshot must have no externally mutable fields. It may share immutable normalized records with a successor. Release retired snapshots when the final in-flight reader completes.

```go
// Illustrative ownership boundary. Mutable builder state stays private.
type Store[T any] struct {
    current atomic.Pointer[T]
}

func (s *Store[T]) Load() *T { return s.current.Load() }

// Only the domain publisher calls publish after validation.
func (s *Store[T]) publish(next *T) { s.current.Store(next) }
```

Index observations by target namespace and workload, bindings by image and workload, findings by image and advisory, evaluations by resource and control, and membership by framework. Maintain separate evidence by evaluation. Avoid a full namespace × image × CVE materialization. A reverse reference count or equivalent dependency index must remove data when the last eligible binding disappears.

Reader code must not sort a shared slice in place, append to shared backing arrays, or mutate shared maps through pointers. Copy only the projection needed for a request. Test for races and memory pressure when a new snapshot, the previous snapshot, queued work and many readers coexist.

## 10. Freshness, coverage and degraded operation

### 10.1 Three independent signals

Keep publication state, collector activity and scan age separate. A healthy sync may contain old scans. A background refresh must not hide an existing stale warning.

| Field | Meaning |
|---|---|
| `revision` | Opaque content token for one domain and authorized inventory scope. Independent of clock ticks and retry counts. |
| `generatedAt` | UTC time at which this response was assembled. |
| `lastSyncAttemptAt` | Start time of the latest domain reconciliation attempt. |
| `lastSyncAt` | Last successfully completed reconciliation of required inventories and due primary data, including an unchanged pass. A failed or incomplete pass cannot advance it. |
| `lastScanAt` | Newest verified scan time among contributing visible observations. |
| `oldestScanAt` | Oldest verified scan time among contributing visible observations. |
| `unknownScanTimes` | Number of visible observations without a verified source time. |
| `state` | Data availability and quality as defined below. |
| `refreshing` | A reconciliation is active. This does not imply the previous snapshot is unusable. |
| `scanAge` | `current`, `old`, `mixed` or `unknown` based on visible producer timestamps. |

Use documented report creation time where supported, then the validated producer timestamp annotation for the corresponding scan. Parse UTC/RFC 3339 and the fixture's Unix seconds using the field-specific decoder. An object's `metadata.creationTimestamp` indicates object age only. Never substitute it for scan time. Missing, invalid or implausibly future producer times become unknown. Allow five minutes of clock skew by default.

Start with an operator-configurable age threshold of 24 hours. If every known observation is older and none is unknown, show old. With both old and current observations, or a mixture of known and unknown, show mixed. With no verified time, show unknown. Never infer freshness from the most recent report alone.

### 10.2 Domain and response states

For an authorized query, assess the visible inventory and current collector health in this order. A successful response always has a usable projection, including the verified empty case. An inventory with visible failures and no usable GET payloads is unavailable if the transport failed throughout. Completed producer reports explicitly marked unsupported or failed are usable diagnostic observations, even if none carry measurable findings.

| Situation | State and HTTP behavior | Display |
|---|---|---|
| Caller lacks permission | 401 or 403, or 404 for a hidden detail | Clear cached rows immediately. |
| Required source access revoked | 503 `source_access_denied` | Withdraw affected data. Do not retain it in a stale response. |
| First pass still working and no publication | 503 `initializing` with `Retry-After` | Loading progress, no fake totals. |
| No valid snapshot and source unavailable | 503 `sync_unavailable` | Explain the outage and retry policy. |
| Previous valid snapshot but a required inventory failed or exceeded its age budget | 200 `stale` until stale serving expires | Persistent last-good timestamp and warning. Retain independent partial-data warnings. |
| Inventory complete and no visible observed records | 200 `empty` | No scan records observed. All unmeasurable totals are null. |
| Visible gaps, failed records, incomplete required payloads or unverified links | 200 `partial` | Show known results with missing counts. Never fill gaps using unrelated totals. |
| Required evidence present and current | 200 `ready` | Counts can legitimately be zero. Show source scan age separately. |

A filtered search yielding no matches on valid data returns `items: []` and `total: 0` without changing the domain to empty. Optional evidence loss is an evidence warning, not a reduction in the number of measured evaluations. A configured disabled feature is not a failure.

Make any known mandatory inventory failure stale immediately. The watchdog also marks a source stale if its last successful inventory exceeds three configured intervals while waiting for recovery. When a partial publication has no prior complete pass, use the actual successful inventory timestamps for this watchdog and keep `lastSyncAt` null. Serve previously verified data for at most 30 minutes after its last valid inventory by default. After that return 503 and stop showing retained rows. Revalidate authorization on every response. Revoke at the next request once the changed policy or source denial has been observed. Never promise instantaneous detection of cluster-side revocations between polls.

### 10.3 Observed scan coverage

Use the label **Container observations analyzed**. The baseline denominator is distinct in-scope container observations present in VMS, including identifiable records without a resolved digest. Unknown target identities must be isolated from restricted readers and counted in operator diagnostics. This is not a percentage of every workload or pod in the cluster.

Assign each observation exactly one outcome using the following precedence. Keep extra reason codes as annotations, never additional denominator entries.

| Outcome | Meaning |
|---|---|
| `unsupported` | Producer reports an unsupported object or image schema. |
| `failed` | Producer reports failure or payload is irrecoverably invalid for this adapter. |
| `pending` | Scan or initial background fetch is explicitly in progress. |
| `unresolved` | Missing, conflicting or unavailable report, or other unknown completion state. |
| `analyzed` | Verified completed binding and usable full report, including an explicit zero-match report. |

```text
observed = analyzed + pending + unsupported + failed + unresolved
coveragePercent = observed > 0 ? 100 × analyzed / observed : null
```

A record with some invalid individual matches may still yield known findings if the complete document decoded and the image association is valid. Mark the result partial, count omitted matches and label coverage as report availability. A truncated document never qualifies.

For example, 280 analyzed, 8 pending, 5 unsupported, 5 failed and 2 unresolved give 300 observed and 93.33% analyzed. Orphaned image reports are outside that denominator. Show “280 of 300 observed container records analyzed” rather than “93% of the cluster scanned.”

When all records are unsupported, coverage is 0%, measured findings are null and the UI has a visible explanatory state. If there are no observations, coverage is null. A complete valid scan with no matches yields zero findings. Keep these cases separate in fixtures and TypeScript types.

Compliance uses **observed resources**, **resources with evaluated controls** and **evaluated catalog controls** as separate counters. Never reuse the vulnerability coverage numerator.

### 10.4 Failure handling

| Event | Required action |
|---|---|
| One changed object times out or returns 5xx | Retry within the budget. Keep a pending key. Withdraw that object's changed contribution from a new partial view and mark the gap. |
| Required LIST ends before all pages arrive | Reject that inventory attempt. Do not infer deletions. Serve a previously authorized view as stale until expiry. |
| GET returns 404 or a replacement UID | Do not attach the old payload. Invalidate the binding, schedule targeted re-inventory and wait for confirmation. |
| Kubernetes 401 | Stop serving the affected credential profile, refresh approved credentials through their normal lifecycle and require a successful authorized reconciliation before restoring reads. |
| Kubernetes 403 | Close the affected source gate and clear dependent data. A required source blocks its domain. Losing optional evidence withdraws only those details. |
| Kubernetes 429 | Respect server delay, reduce pressure, coalesce retries and expose throttling. Browsers never retry the upstream operation directly. |
| Storage absent or incompatible | Identify the missing group/resource or incompatible shape in operator diagnostics. Never present it as a valid empty scan. |
| Server returns a sudden empty inventory following an outage or storage restart | Recheck discovery and confirm with a second full inventory before mass removal. In the interim mark the previous view stale, subject to access and age limits. |
| Query exceeds its budget | Cancel it and return a bounded error. No unfiltered fallback and no truncated result disguised as complete. |
| Auth policy unavailable or invalid | Fail closed. A cached result cannot substitute for authorization. |

## 11. Query semantics and consistency

### 11.1 Read pipeline

1. Authenticate and resolve the action, target namespace ceiling and cluster-scope eligibility. Reject unrecognized or invalid parameters before expensive work.
2. Load a single published domain snapshot. Select authorized targets and their permitted associations. Reduce metadata, warning counts and evidence to the same scope.
3. Apply inventory filters `namespace` and `kind`. A namespace filter excludes cluster-scoped targets. Generate or retrieve the revision for this projected scope and check a supplied revision.
4. Calculate coverage and source-time bounds on that inventory. Apply the route's remaining filters. Aggregate on the correct identity keys, then sort deterministically.
5. Apply offset and limit to parent rows. Paginate child relationships independently. Do not compute a total by summing only one page.
6. Serialize whitelisted DTOs, verify the permission generation and response bounds, record metrics, and discard request-local references on return.

All handlers share one implementation of this pipeline. A detail handler starts from the same authorized relation and then looks up the ID. It must not read an unfiltered global object by ID and prune fields afterward.

### 11.2 Filter behavior

| Filter | Population and semantics |
|---|---|
| `namespace` and `kind` | Repeated exact inventory selectors. Values within a dimension are OR. Independent dimensions are AND. Kind selects target resource kinds. |
| `severity` | Repeated severity values. For vulnerabilities filter the visible finding, then group. For compliance filter table rows according to the displayed control severity or matching evaluation on a resource. |
| `fixable`, `inUse` | Each accepts one of `true`, `false` or `unknown`. Omission selects all. Relevance is evaluated on individual exposures. |
| `search` | Trim, Unicode-aware case folding and literal substring match. No regular expressions. Search safe authorized fields only. Vulnerabilities search primary and related IDs, packages, workload names and image references. Compliance searches IDs, control names and resource identifiers. |
| `status` | Only the route's documented enum. On compliance tables this selects the derived row result. Diagnostic status selects inventory outcome. |
| `framework` | One exact catalog ID. Omission selects all observed IDs. Only the framework selector changes control membership. |
| `imageId`, `workloadId`, `advisoryId`, `packageId` | Exact opaque IDs returned by the same projection. An invisible or nonexistent relationship produces no matching rows. |
| `sort`, `order` | Use only the enumerated sort keys for that route. `asc` or `desc`. Null sorts last in both directions. Use a final ascending stable ID tie-breaker. |

A text match on a workload narrows the contributing association set to that workload. A match on an advisory can retain all its visible package variants. Search conditions combine as OR across the supported fields of one association. Do not expand a matched parent back into unrelated hidden or filtered children.

For inventories with no finding-level constraints, include verified zero-finding rows and eligible unresolved workload records. Under a finding-specific constraint show only rows with a matching verified finding. Keep the unfiltered coverage context visible. Count unmeasured records independently. Never represent a clean or unresolved asset as affected.

**Facets.** The summary returns `counts` for the full selected result and `severityChoices` using the same scope and filters except severity. The donut and aggregate labels use `counts.severity`. The severity selector uses `severityChoices` so users can add a second severity. Framework cards ignore the selected framework and table-only filters while honoring namespace and kind. Diagnostic filters never change the finding totals.

### 11.3 Revision protocol

A revision is an opaque content identifier scoped to a domain, deployment cluster ID, effective authorization projection, selected namespace/kind, compatible schema and rules, catalog where applicable, and visible normalized evidence. It excludes request time, retry counters, list order and hidden records. Use a deterministic canonical serialization and a standard content digest. Use scoped component fingerprints and immutable indexes to avoid serializing the entire dataset on each read. A revision is never an authorization token.

1. Fetch the domain summary without `revision`. Record the returned token with the scope, filter state and current user session.
2. Request the table, charts, dependent pages and detail endpoints with that token and the same inventory selectors. Pass the same finding filters for drill-downs. Only new bootstrap requests may omit the token in the shipped UI.
3. If the current authorized content differs, return 409 `revision_changed` with no row data. Discard dependent requests and reset pagination. Fetch a fresh summary and retry once. If another conflict occurs, show “Results changed. Reload this view.” Stop automatic retries.
4. A changed filter set creates a new client query key. Changed namespace or kind requires a new scoped revision. A new search or sort can reuse the same inventory revision. Recheck permissions before revision handling.
5. Do not change the token when an identical reconciliation succeeds, a clock threshold crosses, or another namespace changes outside the authorized projection. Updated freshness metadata may accompany the same token.

There is no requirement to keep old snapshots for disconnected clients. In-flight readers can finish on the snapshot they acquired subject to the read gate. Authorization failures supersede revision conflicts. An organization change, logout, 401, 403 or source-access withdrawal invalidates client caches immediately. A browser cannot retract data already delivered. Do not retain it across authorization checks.

### 11.4 Sort, status and preview conventions

Default to the first sort key and default direction listed for the operation in OpenAPI. For advisory severity order, use CVSS descending as the second key. Rank direction follows the specified severity order with Critical first in descending order. Unknown severity is the lowest rank. Missing numeric values are always last. The `status` sort on aggregate compliance rows places failures first, then indeterminate, passed, excepted, skipped and no-data in ascending order. Name sorting uses case-folded display text with the stable ID as fallback. For image rows, display the first ordered visible tag or the digest. For a finding's package name use its installed package identity.

The `namespace` field offered by the selector route comes from authorized target namespaces. A specific namespace is identified by its name in the inventory filter even when its row has an opaque ID. A selector query cannot enumerate hidden values. A realm with no observations can still display the fixed severity vocabulary and the public catalog.

A bounded preview must declare how many elements exist or whether some were omitted. Cap text by Unicode code points and lists by the contract limit. Do not truncate IDs, valid URLs or digests into new values. Optional unsafe or oversized text may be withheld with a warning. A missing fix version in a shortened preview must never change `fixable`. A read of a valid zero-match workload still returns its detail. Finding-specific filters that remove the entire authorized relation return an empty collection or 404 for a single invisible parent.

### 11.5 Bounds

- `limit` defaults to 50, maximum 200. `offset` is a nonnegative integer, maximum 1,000,000. Offset beyond the last row returns an empty page with the true total. Do not allow integer overflow.
- Limit repeated inventory values to 50 per parameter, distinct severity values to six and search text to 128 Unicode characters. Allow only nonempty, length-bounded identifiers. Reject ambiguous duplicate single-valued parameters, invalid numbers and unrecognized parameters.
- Start with an 8 KiB request-target limit, a 1 KiB sync body, a 2 MiB uncompressed JSON response limit and a 5 s query budget. Reject an oversized page with an actionable `response_too_large` error. Do not silently drop child rows. Keep long collections behind paginated routes.
- Cap query concurrency per instance, initially 16 active calculations and 32 waiters. Honor cancellation while waiting and within large group/sort operations. Reject sustained excess load with 429 and a bounded retry delay. Do not cache unbounded combinations of free-text filters.

## 12. Resource API

### 12.1 Transport

Base path under the Grafana deployment root is `/api/plugins/apoorva64-kubescape-app/resources/v1`. Resolve it through Grafana's runtime so deployments under a URL subpath work. Inside the Go HTTP adapter, mount `/v1/...`. All routes below are relative to that base. GET has no request body. Responses are JSON. No native datasource, external API key or browser-side Kubernetes token is required.

The companion OpenAPI 3.1 file specifies required fields, nullability, parameters, defaults and response models. This document governs data semantics, filtering and failure policy. A mismatch between the two is a release defect. Additive optional fields are compatible within v1. Changing the counting unit, removing a field, or reinterpreting a filter requires an explicit migration.

**Data envelope.** A successful data response is `{meta, data}` for a single record, or `{meta, total, limit, offset, items}` for a collection. The domain summary carries the complete coverage counters. Lists and details carry the revision, freshness and warning codes so they do not have to repeat all aggregates. Operations responses have their own bounded, operator-only shape. IDs in paths are opaque and decoded exactly once.

### 12.2 Vulnerability routes

| GET route | Result |
|---|---|
| `/vulnerabilities/summary` | Finding totals, severity choices, fix distribution, coverage and known omissions |
| `/vulnerabilities/ranking` | First N groups by finding count, grouped by package, image, workload or namespace. Each bar returns its own severity distribution and group identifier. |
| `/vulnerabilities/cves` | Advisory parents. A vendor advisory can appear even when there is no CVE ID. |
| `/vulnerabilities/cves/{id}` | Overview with bounded description, safe links, related identifiers and evidence summary |
| `/vulnerabilities/cves/{id}/packages` | Installed variants grouped by package, including count of affected images and fix breakdown |
| `/vulnerabilities/cves/{id}/images` | Verified images affected by this advisory |
| `/vulnerabilities/cves/{id}/workloads` | Workloads with a visible exposure to this advisory |
| `/vulnerabilities/images` and `/vulnerabilities/images/{id}` | Image inventory and scalar detail with visible aliases |
| `/vulnerabilities/workloads` and `/vulnerabilities/workloads/{id}` | Workload inventory and scalar detail including association state |
| `/vulnerabilities/workloads/{id}/containers` | Container observations, image binding, producer state, known count and reason |
| `/vulnerabilities/findings` | Filterable per-image/per-package finding rows. Use the returned package ID and advisory ID to inspect actual fix versions. |
| `/vulnerabilities/exposures` | Container-level relationships and relevance. Use image and workload selectors for drill-down. |
| `/vulnerabilities/namespaces` | Namespace aggregates computed over authorized associations |
| `/vulnerabilities/diagnostics` | Filtered record-level outcomes and safe reason codes. Global unreferenced reports are in the operator view only. |

Use `GET /vulnerabilities/workloads?imageId=…` for an image's workloads and `GET /vulnerabilities/images?workloadId=…` for a workload's images. A detail can return a bounded preview, but the client must use the collection route for the full relationship.

### 12.3 Compliance routes

| GET route | Result |
|---|---|
| `/compliance/summary` | Scoped observed score, evaluation severity counts, distinct resource counts, evidence availability and unmapped controls |
| `/compliance/frameworks` | Paginated catalog cards including source, membership and denominator |
| `/compliance/controls` and `/compliance/controls/{id}` | Control aggregates and contextual control definition with safe documentation |
| `/compliance/resources` and `/compliance/resources/{id}` | Target resource aggregates and selected resource detail |
| `/compliance/evaluations` | Resource–control rows filtered by `controlId` or `resourceId` and optional result. Both directions use the same relation. |
| `/compliance/evaluations/{id}/evidence` | Paginated, sanitized rule paths and reviewed guidance. A pending relationship has an explicit state on its evaluation. |

For a control drill-down, choose `framework=nsaframework`, open C-0057 (Privileged container) and request `/compliance/evaluations?controlId=C-0057&status=failed&framework=nsaframework` with the current scope and revision. Selecting a resource loads evidence by evaluation ID. If the control is absent from that selected membership, the collection is empty.

### 12.4 Operational and selector routes

| Method and route | Access | Contract |
|---|---|---|
| `GET /filters` | Reader | Specify `domain` and `field`. Return paginated authorized choices, optionally narrowed by search. Do not use global namespace discovery. |
| `GET /status` | Operator | Saved profile display data, connectivity from recent checks, resource discovery and domain availability. No live cluster fetch on this route. |
| `GET /sync` | Operator | Current instance, domain attempts, last success, queue depth, source state, omissions and bounded warnings. |
| `POST /sync` | Operator | Empty JSON object. Return 202, accepting replica, request ID, coalescing flag and suggested polling delay. Reconcile both domains. Does not bypass version checks. |

A refresh response acknowledges scheduling only. It is not evidence that a new scan completed. If the next status request reaches a different replica, display its local state and fall back to normal refresh. Do not repeatedly POST.

### 12.5 Complete summary example

The example uses the three observed container records in §7.4. Times and tokens are illustrative. In the second example, a failed revision check contains no data extracted from the new view. The OpenAPI document also includes a paginated advisory response, a partial compliance summary and an accepted sync response.

```json
{
  "meta": {
    "domain": "vulnerabilities",
    "revision": "vulnerabilities-example-184",
    "catalogRevision": null,
    "state": "ready",
    "refreshing": false,
    "scanAge": "current",
    "lastScanAt": "2026-12-22T11:45:00Z",
    "oldestScanAt": "2026-12-22T10:00:00Z",
    "unknownScanTimes": 0,
    "lastSyncAt": "2026-12-22T12:00:00Z",
    "lastSyncAttemptAt": "2026-12-22T11:59:57Z",
    "generatedAt": "2026-12-22T12:00:05Z",
    "warnings": []
  },
  "data": {
    "clusterName": "demo",
    "counts": {
      "uniqueAdvisories": 2,
      "packageVariants": 3,
      "imageFindings": 3,
      "exposures": 5,
      "affectedImages": 2,
      "affectedWorkloads": 3,
      "severity": {
        "critical": 1, "high": 1, "medium": 1,
        "low": 0, "negligible": 0, "unknown": 0
      },
      "fixes": {"available": 1, "unavailable": 1, "unknown": 1}
    },
    "severityChoices": {
      "critical": 1, "high": 1, "medium": 1,
      "low": 0, "negligible": 0, "unknown": 0
    },
    "coverage": {
      "basis": "observed-container-records",
      "observed": 3, "analyzed": 3, "pending": 0,
      "unsupported": 0, "failed": 0, "unresolved": 0,
      "coveragePercent": 100
    },
    "omittedMatches": 0
  }
}
```

```json
{
  "error": {
    "code": "revision_changed",
    "message": "Results changed. Reload the summary and restart at page one.",
    "requestId": "req-example-012"
  }
}
```

### 12.6 Error contract

| HTTP | Stable codes | Client behavior |
|---|---|---|
| 400 | `invalid_request`, `invalid_filter` | Correct the stated public field. Do not echo raw input. |
| 401 | `unauthenticated` | Clear data and request authentication. |
| 403 | `forbidden` | Clear the affected scope. Do not probe other namespaces. |
| 404 | `not_found` | Close inaccessible details. Avoid disclosing whether the object exists. |
| 405 | `method_not_allowed` | Return `Allow`. No state change. |
| 409 | `revision_changed` | Rebootstrap once as specified in §11. |
| 413 / 414 | `request_too_large`, `uri_too_long` | Reduce payload or selector count. |
| 422 | `response_too_large` | Reduce page size or narrow the request. |
| 429 | `rate_limited` | Honor `Retry-After` and do not multiply retries. |
| 500 | `internal_error` | Show request ID only. Record a sanitized operator error. |
| 503 | `initializing`, `sync_unavailable`, `source_access_denied`, `invalid_config` | Follow §10. Retry only transient conditions within the UI budget. |
| 504 | `query_timeout` | Offer a narrower query. Keep the page responsive. |

Grafana or a reverse proxy may return its own error body before the request reaches the plugin. The client handles status codes and non-JSON responses without displaying upstream HTML or stack traces.

### 12.7 Example browser exchange

The client initially knows the namespace and active filters. It obtains the revision from the first request. The following example uses the unfiltered population of §7.4 and omits the shared proxy prefix.

```http
GET /vulnerabilities/summary
GET /vulnerabilities/cves?revision=vulnerabilities-example-184&limit=1&offset=0
GET /vulnerabilities/cves/ADV-1?revision=vulnerabilities-example-184
GET /vulnerabilities/cves/ADV-1/packages?revision=vulnerabilities-example-184
GET /vulnerabilities/cves/ADV-1/workloads?revision=vulnerabilities-example-184
```

The first page contains one parent out of two. The selected advisory has two package variants, two affected images and three affected workloads. Only the overview and first active detail tab need requests on expansion. Fetch other relationships when the user selects them. If a namespace is selected, add it to every request and obtain the corresponding new revision. Closing the row cancels outstanding detail reads.

## 13. Implementation boundaries

### 13.1 Go packages

Keep the existing scaffold and `pkg/api/dto.go` as migration inputs. These are recommended package boundaries. Prefer small packages with real owners to one interface per file.

| Package | Owns | Dependency rule |
|---|---|---|
| `pkg/plugin` | SDK entry points, app settings, health, lifecycle, request context extraction and wiring | Only SDK-specific boundary plus a thin telemetry adapter |
| `pkg/policy` | Pure action checks, namespace intersection, validated immutable scope, profile ceilings | No network calls from the query engine |
| `pkg/kubescape` | Fixed GVRs, typed metadata and payload decoder, error classification, HTTP limits and discovery | No Grafana SDK or display logic |
| `pkg/domain` | Identities, evidence models, CVSS and fix normalization, outcome precedence, scoring and invariants | No Kubernetes or Grafana types |
| `pkg/catalog` | Embedded pinned framework membership and approved display metadata | Offline and deterministic |
| `pkg/syncer` | Scheduling, inventory, diff, retries, dependency tracking, evidence and publication decisions | Owns the mutable ingestion cache |
| `pkg/store` | Immutable domain revisions, compact indexes and reader handles | Exposes read-only operations to queries |
| `pkg/query` | Authorized projection, filtering, grouped totals, search, charts and sorting | Cannot access Kubernetes or enumerate unrestricted data without scope |
| `pkg/api` | Routing, validated parameters, bounded output, error shapes and DTO mapping | Handles typed domain queries and a narrow sync command |
| `pkg/telemetry` | Registry, timing, bounded label dictionaries and logging helpers | No raw finding data in labels |

Use the SDK HTTP adapter for `CallResource`. Supply the authenticated scope through middleware before dispatch. Store dependencies explicitly on the instance. An SDK-independent test should be able to run the entire query path against a synthetic snapshot. A transport test should be able to construct an API with no Kubernetes client whatsoever.

### 13.2 UI implementation

| Area | Responsibility |
|---|---|
| `src/plugin.json` and `src/module.tsx` | App registration, backend executable, page includes, configuration and compatible version range |
| `src/api/` | Generated or checked contract types, runtime client, error normalization, cancellation and scoped cache keys |
| `src/pages/` | Vulnerabilities, Compliance and admin surfaces, shared navigation and route parsing |
| `src/components/common/` | Scope bar, status banner, severity chips, coverage strip, charts, accessible table, pagination and drawer |
| `src/components/vulnerabilities/` | Advisory details, image and workload rows, package variants, exposures, namespace and diagnostics views |
| `src/components/compliance/` | Framework cards, controls, resources, evaluation evidence and remediation copy controls |

Use `@grafana/ui` and Grafana theme tokens. Prefer a small SVG or CSS chart with a text equivalent for basic bars and donuts. No third-party analytics, dynamic code evaluation or external network requests from report content. Leave generated scaffold internals in `.config/` alone unless a separately reviewed toolchain migration requires them.

Client keys include the session/organization, profile, domain, revision, full normalized filters, sort, requested page and parent ID. Coalesce identical in-flight requests. Keep result caches in memory, clear them on access change and avoid persistent browser storage of vulnerability details. Do not retain large arrays of all previously visited pages. Initially cap at 20 recent data responses per page instance and disable background polling when the tab is hidden.

During initialization poll the bootstrap endpoint with bounded backoff, starting around two seconds and capping at 30 seconds. After two minutes show a manual retry option and continue at most once per minute while visible. On ready views, a configurable 60-second refresh checks the current summary. Record the last user navigation sequence to prevent an old response from replacing a newly selected scope. On a domain revision change refresh dependent widgets together. A lost session clears the view even if a stale browser response arrives later.

### 13.3 Contract ownership

Use the companion OpenAPI schema as the source for response shapes and allowed public parameters. No free-form `any` object may transport raw Kubernetes content. Generate TypeScript types from the pinned contract in CI or run fixture compatibility checks in both languages. Go pointers or explicit nullable types must survive JSON encoding as null where specified. Do not attach `omitempty` to required nullable fields. Use empty arrays for measured empty collections. Never use a missing array to signal upstream failure.

## 14. Operations and performance

### 14.1 Observability

Register metrics via the backend SDK's supported collector path. Register process-level collectors once and release per-instance contributions on disposal. A disabled metrics scrape must not affect ingestion. The plugin does not depend on a Prometheus installation. All names below have prefix `kubescape_plugin_`.

| Metric suffix | Type | Bounded labels and interpretation |
|---|---|---|
| `sync_total`, `sync_duration_seconds` | Counter, histogram | `domain,result`. Full, unchanged, partial, failed or canceled passes |
| `sync_last_success_timestamp_seconds` | Gauge | `domain`. Last completed required sync, including no-op |
| `sync_objects_total` | Counter | `resource,change`. Created, changed, reused, deleted or rejected |
| `sync_pending_objects` | Gauge | `resource,reason`. Retry, verification, dependency or enrichment backlog |
| `kubernetes_requests_total` | Counter | `resource,verb,status_class,purpose`. Separate inventory, change, retry, verification, enrichment and health |
| `kubernetes_request_duration_seconds` | Histogram | `resource,verb`. Report client-side limiter wait separately |
| `kubernetes_decoded_bytes_total` | Counter | `resource,verb`. Decompressed bytes read by the adapter |
| `limiter_wait_seconds`, `kubernetes_throttled_total` | Histogram, counter | `resource`. Local wait and upstream 429 respectively |
| `cache_entries`, `cache_lookups_total` | Gauge, counter | `resource` and bounded `outcome` for lookups |
| `snapshot_build_duration_seconds`, `snapshot_publications_total` | Histogram, counter | `domain`. Record builds separately from successful publication |
| `snapshot_content_age_seconds`, `inventory_age_seconds` | Gauge | `domain` or `resource`. Content can be old while polls are healthy |
| `query_duration_seconds`, `query_response_bytes` | Histogram | `route_group`. Use route templates or fixed identifiers, never full URLs |
| `query_errors_total`, `authz_denied_total` | Counter | `route_group,reason` with fixed values |
| `rejected_objects_total`, `revision_conflicts_total` | Counter | `resource,reason` or `domain` |

Do not label metrics with CVE IDs, users, request IDs, namespaces, tags, image digests, object names, arbitrary errors, sync IDs or content revisions. Report process-wide age as the worst active instance age where the metric has no instance dimension. Keep detailed counts behind operator authorization. Protect the metrics endpoint accordingly. Diagnostic counters are operational data, not a way to bypass application permissions.

Log sync start and completion, duration, changed object counts, status transitions and sanitized error classes. Include correlation IDs in protected logs only where needed. Sample repetitive failures. Never log raw request URLs, body content, upstream payloads, kubeconfig data or CVE descriptions.

### 14.2 Service indicators and initial thresholds

| Signal | Trigger | Action |
|---|---|---|
| Source overdue | Last completed inventory older than three intervals | Show stale and check connectivity, credentials and worker queue |
| Authorization failure | A required source returns 401/403 | Withdraw data, verify least-privilege verbs and profile, resync after recovery |
| Sustained throttling | More than 1% upstream 429 over 10 min with meaningful traffic | Reduce burst/concurrency, inspect replica count and stagger work |
| Revalidation deadline missed | Any due object older than its allowed verification window | Show verification warning and inspect throughput |
| Known scan age over threshold | One or more visible scans older than 24 h by default | Inspect operator schedule and failed scans. Plugin refresh cannot generate scans. |
| Evidence unavailable | Persistent backlog over two polling windows | Check optional WCS permissions, evidence identity and byte limits |
| High memory | Approaching the agreed process budget during publication | Reduce decode concurrency, inspect retained references and avoid caching duplicate payloads |

These are operational starting points. Measure false positives before enabling paging. Alerting, if desired, belongs to the deployment's existing monitoring system.

### 14.3 Test profiles and timing

Pods, workload identities, container bindings, unique images and findings are different dimensions. The reference environment is approximately 300 pods. Use 300 synthetic **workload identities** for medium rather than assuming a one-to-one deployment mapping.

| Per active instance | Small | Medium release gate | Large characterization |
|---|---:|---:|---:|
| Workloads | 30 | 300 | 2,000 |
| Container observations | 40 | 450 | 3,000 |
| Unique images | 15 | 150 | 800 |
| Distinct image findings | 5,000 | 75,000 | 500,000 |
| Compliance resources | 40 | 400 | 2,500 |
| Average observed controls per resource | 40 | 80 | 100 |
| Warm summary p95 | <50 ms | <100 ms | <200 ms |
| Warm list p95, 50 rows | <100 ms | <200 ms | <500 ms |
| Warm detail p95 | <100 ms | <200 ms | <500 ms |
| Detail GETs on a clean verified no-change pass | 0 | 0 | 0 |
| Upstream reads caused by dashboard navigation | 0 | 0 | 0 |

Times are backend handler targets including authorization, projection, computation and JSON serialization, excluding network and browser rendering. Test on a published baseline of 2 CPU cores and 1 GiB available to the backend test process for medium. Grafana server consumption needs separate pod headroom. Record CPU limits, Go version, garbage collection settings, fixture seed, host, number of active replicas and test duration. Report p50/p95/p99, errors, 429s, heap, peak RSS and time to first useful snapshot. Do not count an immediate error as a successful low latency.

**Protocol.** Warm for 30 seconds. Measure at least five minutes and at least 1,000 successful observations per route class with eight concurrent readers. Mix unfiltered summaries, common namespace queries, high-cardinality searches, late pages and details. Execute at least one incremental update under load. Run a separate 50-reader burst for resilience and admission, a cold-start run and a multi-replica run. Use deterministic synthetic reports with shared images, high fan-out and repeated packages. The large profile is a published capacity experiment, not a production support claim.

### 14.4 Memory and upstream cost

Initial medium planning budget in MiB for one plugin instance:

| Component | Planning range |
|---|---:|
| Normalized findings, safe labels and descriptions | 40–100 |
| Workload and image associations | 5–20 |
| Compliance and permitted evidence | 10–30 |
| Indexes | 20–50 |
| Temporary processing during publication | 50–150 |

Measure both steady and peak memory including runtime, readers, descriptors and old snapshot retention. Start with a medium target of 384 MiB steady RSS and 640 MiB peak in the isolated benchmark. These are gates to verify or formally revise, not guaranteed sizing. No raw manifests retained after normalization. Bound interning tables and release old entries after replacement. Avoid quadratic joins and eager allocation of the exposure cross-product.

**Read cost model.** For a domain pass, estimate list calls from actual continuation pages. Object GETs equal distinct required cache misses plus retries, due audits and eligible enrichment. If 450 summaries and 150 referenced manifests are all cold, up to 600 base object GETs are needed before retries. At 10 requests/s with burst 20, issuing those GETs through one limiter alone takes at least about 58 seconds. This ignores LISTs, data transfer, contention, decoding and compliance work. Initial views must therefore support warming up. Five changed eligible objects on an otherwise stable pass cost five successful detail GETs if they have no new dependencies. Polling still costs metadata bandwidth.

## 15. Verification and release criteria

### 15.1 Required test matrix

| ID | Input or failure injection | Expected result |
|---|---|---|
| T01 | §7 golden rows plus duplicate locations | Exact counts at every scope. Additional locations do not add findings. |
| T02 | Two tags for one digest and a reused tag resolving to two digests | Two image identities in the latter case. No join by tag alone. |
| T03 | Two containers on one workload, same image, one finding | One affected workload, one distinct image finding, two exposures. |
| T04 | Valid `all` reference, separate `relevant` report, disabled relevance, absent and empty references | No double counting. Unknown when applicability is unproven. |
| T05 | Operator-namespace fallback with conflicting digest | Reject association, retain unresolved observation, no fallback to slug. |
| T06 | Missing target UID, reused object name, changed object UID | No old payload inherited. Record the target identity limitation. |
| T07 | One workload-scoped suppression and two consumers of the digest | Other exposure survives. Restricted counts match the example. |
| T08 | Unknown severity, Negligible, zero CVSS, contradictory fix versions, related advisory IDs | Distinct buckets, zero preserved, unknown fix, no false alias merge. |
| T09 | No observations, all unsupported, all analyzed clean, partial known set, empty search | Five distinguishable UX states. Percentages match §10. |
| T10 | §8 four scored controls, skipped-only and absent catalog members | 98.5% observed, 25% fully passed, four of six evaluated, six failed pairs. |
| T11 | Pinned upstream mixed-status ID list and passed-with-zero-IDs case | Documented upstream and reconstructed results differ as expected. No silent relabeling. |
| T12 | C-0327 plus a synthetic unmapped ID | First maps to AgentRuntimeHardening only in this catalog. Second appears in All observed and unmapped diagnostics. |
| T13 | One resource with three failed controls and many paths | One failed resource, three evaluations, paths counted only in evidence. |
| T14 | WCS generation mismatch, forbidden optional detail and late evidence | Summary remains usable. No old fixes, unsafe fields or synchronous cluster reads. |
| T15 | Metadata-only pages, equal collection versions, changed item version | Only changed required objects are read. Page maximum equality does not skip the change. |
| T16 | More than one page, empty intermediate page, repeated cursor, expired cursor, partial LIST | Successful complete walks converge. Invalid walks cause no inferred deletions. |
| T17 | Clean verified pass, five changed objects, failed GET with unchanged desired token next pass | Zero then five GETs under stated preconditions. Failed key retried until loaded. |
| T18 | Incomplete version evidence, ordinary unchanged interval and verification deadline | Rolling audits remain bounded and visible. Compatibility mode is disclosed. |
| T19 | Required API returns 401/403, transient timeout, recovery and prolonged outage | Security withdrawal wins over stale serving. Otherwise prior view expires at the configured horizon. |
| T20 | Oversized decoded object, corrupted JSON, cancellation mid-array | No truncated payload contributes a clean result. Decode budget and queue recover. |
| T21 | User A and B have disjoint namespaces on one shared image | No hidden tags, aliases, related objects, warning IDs, scores, filter choices or revision changes caused solely by invisible data. |
| T22 | Nil identity, forged browser role, unbound organization, direct hidden detail, policy revocation while reading | Fail closed. Generic errors. No reuse after access removal. |
| T23 | Server settings include an unapproved profile, upload, executable credential or arbitrary path | Reject configuration before network use and do not silently fall back. |
| T24 | Query parameters out of range, repeated scalar, unsupported values, tie ordering and excessive page | Stable 4xx responses and deterministic pagination without dropped rows. |
| T25 | Revision changes between summary, next page and drawer, then load-balanced replica change | 409 with bounded single retry. Matching replicas accept equivalent tokens. |
| T26 | Time passes and no object changes | Freshness updates, content token stays stable. |
| T27 | Concurrent sync POSTs and 50 readers, then dispose during fetch | Bounded admission, one active domain writer, no orphaned workers or data races. |
| T28 | Synthetic secret markers in rule paths, query strings, configs, errors and report metadata | No marker in public JSON, browser state, logs or metrics. |
| T29 | Settings save during sync and replica rolling upgrade | No cross-profile result reuse or late publication under the new identity. |
| T30 | Actual Grafana navigation including expansion, filters and repeated refresh | No handler-to-Kubernetes reads. Scheduled and health traffic identified separately. |

### 15.2 Test layers

- **Domain** — Table-driven tests, deterministic fixture IDs and permutation tests. Reordering source records cannot change the normalized counts or revision. Compare optimized grouping to a small independent reference implementation.
- **Adapter** — HTTP fixture server with realistic aggregated API responses, opaque tokens, version changes, 410, 429, malformed bodies and cancellation. A fake Kubernetes object tracker alone cannot validate reduced LIST behavior.
- **Policy** — Negative tests at the backend, direct resource proxy and rendered UI. Vary hidden records while holding visible data fixed. Verify serialized scoped output excluding legitimate transport times.
- **Frontend** — Jest and Testing Library for filters, chart totals, keyboard operation, badges, null handling, conflict and permission handling. Playwright for dark/light themes, subpath deployment, narrow layout, direct URLs, disappearing rows and request cancellation.
- **Compatibility** — Use sanitized captures from the target operator and fresh test runs with known versions. Compare exact report inputs before comparing CLI scores. A changed scanner database is not a unit-test failure against a frozen capture.
- **Operations** — Run race, shutdown, cold cache, recovery, forced rotation, multiple replicas and controlled pressure tests. Record results with the build and fixture commit.

### 15.3 Definition of done

Release requires all R1–R8 gates, the relevant T01–T30 cases, contract validation and benchmark evidence for small and medium. A measured exception to a target requires a documented decision, scope adjustment and agreed replacement target before release. Large-profile limitations must be published even when medium passes.

1. Go tests, race detector, vet, frontend typecheck, lint, test suite and production builds pass. The plugin loads on the declared minimum and reference Grafana targets, or its compatibility declaration is narrowed.
2. The supplied 11-framework catalog passes deterministic generation and union checks. Both score modes are tested as distinct concepts. Empty and partial states cannot appear as zero risk.
3. The Kubernetes permissions test proves the minimal read path works without Pods, Secrets, nodes, scan commands or write verbs. Every application route is covered by authentication and authorization tests.
4. Captured upstream request counts establish isolation of query and sync work. A follow-up clean pass hits no detail GETs with verified versions. Evidence expansion never invokes the Kubernetes transport.
5. The OpenAPI document, backend JSON and frontend client agree on status codes, enum values, required nulls, pagination and visibility. Every shipped tab has at least one successful and one degraded end-to-end journey.
6. Distribution artifacts are signed where required. Documentation covers credentials, setup, lack of history, scoring, measured limits, freshness, recovery, upgrades and rollback.

## 16. Delivery and migration

The supplied v2.0 document reports a generated scaffold, installed frontend dependencies, an embedded 11-framework file and draft DTOs in `pkg/api/dto.go`. Treat these as starting assumptions to verify in the checkout. This specification does not certify implementation progress.

| Milestone | Work in order | Exit demonstration |
|---|---|---|
| M0 · Compatibility | Record target versions. Capture sanitized VMS, VM, WCSS and WCS examples. Verify resource scope, version behavior, saved settings and identity propagation. | Valid capability record, working read-only service account and denied unauthorized request. |
| M1 · Semantics | Normalize keys, outcomes and counts. Index a small fixture. Generate the catalog and validate scoring differences. | Golden datasets pass independently of Kubernetes and Grafana. |
| M2 · Secure vertical slice | Bind the deployment profile, set lifecycle ownership, implement the first domain reconciler, read gate, summary and advisory list. Instrument upstream calls. | One authenticated Grafana page transitions from initializing to real results. Second clean pass avoids detail GETs. |
| M3 · Full vulnerability views | Add filtering, indexes, revisions, ranking, packages, relationships, drawers and diagnostics. | User can follow severity → advisory → package → workload without a cluster request. |
| M4 · Compliance | Add WCSS reconciliation, framework cards, resources, evaluations and asynchronous sanitized evidence. | A failing control links to its visible resource and approved guidance. Disabling WCS leaves summary counts unchanged. |
| M5 · Hardening | Exercise failures, HA, credential rotation, policy changes, pressure and accessible interaction. | Test report and reproducible capacity table. |
| M6 · Release | Review schemas, configuration migration, signing, packaging, operator guidance and rollback. | A clean deployment and rollback succeed from documented artifacts. |

### 16.1 Migration from the v2 draft

- Replace integer global revisions with opaque scoped strings. Split source availability from refreshing and scan age. Change unavailable counts to explicit nulls. Update the frontend and backend in the same release.
- Replace a finding-level `inUse` flag with per-exposure relevance. Split `negligible` from `unknown`. Make package variants and evidence independent paginated relationships.
- Replace implicit UI assignment of groups with a verified deployment profile. Reject old arbitrary paths or uploads. Remove obsolete secrets through the operator's approved Grafana configuration procedure.
- Replace the ambiguous score label with observed compliance and explicit coverage. Add a nullable separately sourced upstream field. Keep catalog membership distinct from observed control membership.
- Keep `/v1` for this pre-release revision only if no incompatible public API already ships. If a consumer is in production, publish the changed contract under a new API version and document a migration window.

### 16.2 Rollout and rollback

Start with a trusted operator on one replica and a read-only test profile. Compare known reports, UI totals, query latency and request counters. Then enable a restricted reader and run the cross-namespace suite before expanding access. Gradually restart other replicas to avoid a simultaneous cold read burst. Use one compatible schema and policy generation across mixed-version rollout or isolate the canary.

On regression, disable access to the affected version, restore the previous signed package and its compatible profile/catalog pair, and let memory rebuild. There is no state migration or cluster cleanup. Do not restore an unsafe credential fallback as part of rollback. Retain the compatibility report and redacted metrics for diagnosis.

## 17. Development and deployment reference

### 17.1 Compatibility baseline

These are the target or observed values in the supplied environment. The release matrix must record actual pass/fail results rather than copying the target column into a “verified” column.

| Component | Baseline | Compatibility check |
|---|---|---|
| Grafana | Minimum target 13.2.0, reference 13.4.1 | App routing, SDK context, health, proxy status codes, theme, configuration, HA |
| Backend | Go 1.27.x, `grafana-plugin-sdk-go v0.303.3` | Build, context extraction, supported OS/architecture, shutdown and bounds |
| Frontend | React 19, TypeScript, scaffold webpack, Node 26.4.0 in development | Lockfile install, host-provided React, theme and UI components |
| Kubernetes | Docker Desktop kind v1.31.1 in the supplied lab | Aggregated discovery, resource scope, permissions, LIST and GET behavior |
| Operator | Helm chart `kubescape/kubescape-operator` 1.43.0 in `kubescape` | Enabled scan features, actual production scan schedules and persistence |
| Scanner and storage | Kubescape `v4.0.23`, Storage `v0.0.451` | Typed JSON captures, timestamps, reference resolution and version reliability |
| Catalog | Pinned revision in §8.5 | Member list, contextual names and 295-ID union |

The lab enables continuous scanning and disables runtime relevance, runtime observability, policy/network collectors, node scans, admission control and persistence. It is intentionally lightweight. Production choices must be evaluated independently. A storage restart in this lab may remove scan evidence. The app cannot reconstruct lost records.

### 17.2 Minimal Kubernetes access

Example for a dedicated Grafana service account in namespace `observability`. This example grants cross-namespace collection. Set the self-hosted Grafana workload’s `serviceAccountName` to `grafana-kubescape-reader` if it is the intended pod identity. Check existing Grafana dependencies before changing it. Apply it only where that collection scope is authorized. For a restricted deployment use namespaced Roles or RoleBindings and configure namespaced LIST requests, including the approved storage namespace for image reports. A role bound in selected namespaces does not authorize an all-namespaces LIST.

```yaml
apiVersion: v1
kind: ServiceAccount
metadata:
  name: grafana-kubescape-reader
  namespace: observability
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: grafana-kubescape-read
rules:
  - apiGroups: ["spdx.softwarecomposition.kubescape.io"]
    resources:
      - vulnerabilitymanifestsummaries
      - vulnerabilitymanifests
      - workloadconfigurationscansummaries
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: grafana-kubescape-read
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: grafana-kubescape-read
subjects:
  - kind: ServiceAccount
    name: grafana-kubescape-reader
    namespace: observability
```

For the default sanitized evidence profile, add the following rule to the role. The minimal summary-only profile explicitly sets `evidenceMode=disabled` and omits this rule.

```yaml
- apiGroups: ["spdx.softwarecomposition.kubescape.io"]
  resources: ["workloadconfigurationscans"]
  verbs: ["get", "list"]
```

Do not grant `watch`, wildcard resources, mutation verbs, token issuance, `operatorcommands` or reads of Secrets. Discovery normally follows the cluster's authenticated discovery policy. Verify access to the exact group/version and any health endpoint in hardened clusters. Add only the justified non-resource GET permissions if absent. For a mounted credential, grant access to its actual identity rather than assuming it is the sample service account.

### 17.3 Example deployment-owned profile

The following is an application configuration example for implementation, not a native Grafana setting. The deployment adapter must bind the real server-provided Grafana namespace and approved identity. The optional Editor binding in this example is appropriate only when **every** Editor in that organization should see payments. Remove it for the admin-only default.

```yaml
profileId: security-lab
clusterId: lab-01
kubeContextNamespace: replace-with-verified-grafana-namespace
connectionMode: in-cluster
kubescapeNamespace: kubescape
policyGeneration: "1"
evidenceMode: sanitized
collection:
  mode: all-namespaces
  reportNamespaces: [kubescape]
bindings:
  - role: Admin
    actions: [read, operate]
    allNamespaces: true
    clusterScoped: true
  - role: Editor
    actions: [read]
    namespaces: [payments]
    clusterScoped: false
sync:
  requestsPerSecond: 10
  burst: 20
  workers: 4
  heavyWorkers: 2
  inventoryPageSize: 200
  vulnerabilitySummarySeconds: 60
  reportSeconds: 120
  complianceSeconds: 120
  revalidateSeconds: 900
  staleServeSeconds: 1800
  oldScanSeconds: 86400
```

A restricted profile sets `collection.mode: selected-namespaces` and `collection.targetNamespaces` to an exact nonempty list, reads each approved namespace separately and restricts report traversal. Collection of image data from a central operator namespace can still expose reports inside process memory. Use isolated collectors or deployments when this is unacceptable. Reject unrecognized profile fields and duplicate bindings. Do not select an arbitrary credential profile from a browser parameter.

### 17.4 Reproducible development checks

Use a dedicated local test context. Check the target cluster before running commands. These inspection examples use the current authorized identity. They do not prove the plugin service account's permissions unless they run with that identity.

```bash
kubectl config current-context
kubectl api-resources --api-group=spdx.softwarecomposition.kubescape.io
kubectl auth can-i list vulnerabilitymanifestsummaries.spdx.softwarecomposition.kubescape.io --all-namespaces
kubectl auth can-i get vulnerabilitymanifests.spdx.softwarecomposition.kubescape.io --namespace kubescape
kubectl get vulnerabilitymanifestsummaries.spdx.softwarecomposition.kubescape.io --all-namespaces
kubectl get workloadconfigurationscansummaries.spdx.softwarecomposition.kubescape.io --all-namespaces
```

The supplied lab reports `demo-apps/web-nginx`, `demo-apps/legacy-httpd`, `demo-apps/payments-api` and a separate `default/debug-shell` observation. A previous httpd image report contained 449 raw matches and an unsupported-schema summary was observed for `local-path-provisioner`. Treat the raw count as historical fixture information. A new scan may differ. Never equate it directly to the number of unique advisories or exposures.

If compliance results are absent, verify that the operator's scheduled or authorized posture scan has completed and that WCSS exists. A cluster operator may use the version-matched supported scan workflow in a test environment. Keep all scan initiation permissions and bearer tokens outside the app. Do not require deploying intentionally unsafe workloads to a shared cluster. Use sanitized captures and generated test data.

```bash
# From the repository root with its pinned toolchain and lockfile
npm ci
npm run typecheck
npm run lint
npm run test -- --watch=false
npm run build
go vet ./...
go test -race ./...
mage -v
```

Confirm script names, the Mage target and the executable declared in `src/plugin.json` against the actual scaffold before automating this sequence. Record the final supported commands in the repository README. Load unsigned builds only on isolated development Grafana with the exact plugin ID allowlisted. Use the supported signing process for distribution [G6]. Never commit kubeconfigs, raw scan payloads, cluster-specific local paths, private credentials or reference screenshots containing live data.

### 17.5 Operator runbook

| Symptom | First check | Safe response |
|---|---|---|
| App keeps initializing | Discovery, primary LIST permissions, pending key count and backoff | Allow first reconciliation to complete. Avoid repeated forced refreshes. |
| No CVEs despite nonzero source summaries | `all` reference, digest compatibility and VM GET permission in the storage namespace | Inspect unresolved diagnostics. Do not fall back to a tag-only association. |
| Cluster looks clean after a restart | Storage persistence, latest inventory and coverage denominator | Confirm source data returned and that a valid completed scan is present. |
| No compliance results | WCSS availability and scanner completion | Wait for or arrange an authorized operator scan. |
| Controls show scores but no paths | Evidence mode, WCS permission, generation correlation and sanitization | Explain the missing evidence. Do not weaken redaction or query raw payloads from the browser. |
| Different counts across pages | Query scope, six severity buckets, revisions and replica state | Rebootstrap and compare the same metric unit. Check version skew and affinity. |
| Unchanged passes read many objects | Capability profile, missing versions, overdue verification, retries or changed references | Inspect the purpose counters before tuning QPS. |
| API returns 403 for a valid reader | Grafana namespace, role and binding | Adjust deployment policy through the authorized operator. A broader Kubernetes role will not fix a Grafana grant. |

## 18. Evidence and compatibility references

The draft environment details come from the supplied v2.0 specification. The version-specific references below support implementation decisions. They do not replace a live compatibility test.

### Grafana

- [G1 · Backend plugin system](https://grafana.com/developers/plugin-tools/key-concepts/backend-plugins/) covers plugin subprocesses, resources, metrics and instance lifecycle.
- [G2 · SDK v0.303.3 context and User](https://github.com/grafana/grafana-plugin-sdk-go/blob/v0.303.3/backend/common.go) defines the identity fields available directly to this backend.
- [G3 · Resource request](https://github.com/grafana/grafana-plugin-sdk-go/blob/v0.303.3/backend/resource.go) and [G4 · HTTP adapter](https://github.com/grafana/grafana-plugin-sdk-go/blob/v0.303.3/backend/resource/httpadapter/handler.go) define request context forwarding.
- [G5 · Grafana application RBAC](https://grafana.com/developers/plugin-tools/how-to-guides/app-plugins/implement-rbac-in-app-plugins) describes app roles and authorization integration.
- [G6 · Plugin signing](https://grafana.com/developers/plugin-tools/publish-a-plugin/sign-a-plugin) covers deployment signing.

### Kubernetes and Kubescape Storage

- [K1 · Kubernetes API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/) covers list pagination, resource versions and recovery.
- [K2 · Kubeconfig trust](https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/) and [K3 · RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/) support credential restrictions and least privilege.
- [S1 · Kubescape vulnerability scanning](https://kubescape.io/docs/operator/vulnerabilities/) describes container summaries, manifests and relevance.
- [S2 · Storage v0.0.451 types](https://github.com/kubescape/storage/blob/v0.0.451/pkg/apis/softwarecomposition/v1beta1/types.go) defines `VulnerabilitiesComponents`, report references and the separate severity buckets.
- [S3 · Grype JSON types](https://github.com/kubescape/storage/blob/v0.0.451/pkg/apis/softwarecomposition/v1beta1/grype_types.go) and [scan types](https://github.com/kubescape/storage/blob/v0.0.451/pkg/apis/softwarecomposition/v1beta1/scan_types.go) define matches, ignored entries, rule evidence and configuration summaries.
- [S4 · Storage list and persistence implementation](https://github.com/kubescape/storage/blob/v0.0.451/pkg/registry/file/storage.go) includes `prepareGetList`, `fetchListPage`, `saveObject` and `computeListResourceVersion`.
- [S5 · Storage API registration](https://github.com/kubescape/storage/blob/v0.0.451/pkg/apis/softwarecomposition/register.go) defines the storage-specific full-spec value.

### Scoring and catalog

- [C1 · Kubescape v4.0.23 module dependencies](https://github.com/kubescape/kubescape/blob/v4.0.23/go.mod) identifies the scoring module.
- [C2 · Scoring implementation](https://github.com/kubescape/opa-utils/blob/v0.0.322/score/score.go) contains `GetControlComplianceScore` and `GetFrameworkComplianceScore`.
- [C3 · Control resource IDs](https://github.com/kubescape/opa-utils/blob/v0.0.322/reporthandling/results/v1/reportsummary/controlsummarymethods.go) and [C4 · Resource counter implementation](https://github.com/kubescape/opa-utils/blob/v0.0.322/reporthandling/helpers/v1/listing.go) explain the upstream denominator.
- [C5 · Pinned framework directory](https://github.com/kubescape/regolibrary/tree/87c3605d0c85901a734eb5ae43152c85bcaf4ecb/frameworks) contains the reviewed sets, including [AllControls](https://github.com/kubescape/regolibrary/blob/87c3605d0c85901a734eb5ae43152c85bcaf4ecb/frameworks/allcontrols.json) and [AgentRuntimeHardening](https://github.com/kubescape/regolibrary/blob/87c3605d0c85901a734eb5ae43152c85bcaf4ecb/frameworks/agent-runtime-hardening.json).
- [Kubescape framework documentation](https://kubescape.io/docs/frameworks-and-controls/frameworks/) provides the user-facing score description. Consult the pinned implementation for version-specific edge cases.

