// TypeScript mirrors of docs/kubescape-security.openapi.yaml (Revision 3.0).
// Nullable fields are modelled as `| null`, never as optional/undefined, and
// measured arrays are always arrays.

export type Id = string;
export type Token = string;

export type Domain = 'vulnerabilities' | 'compliance';

export const SEVERITIES = ['Critical', 'High', 'Medium', 'Low', 'Negligible', 'Unknown'] as const;
export type Severity = (typeof SEVERITIES)[number];
export type SeverityKey = 'critical' | 'high' | 'medium' | 'low' | 'negligible' | 'unknown';

export const SEVERITY_KEYS: SeverityKey[] = ['critical', 'high', 'medium', 'low', 'negligible', 'unknown'];

export const SEVERITY_BY_KEY: Record<SeverityKey, Severity> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  negligible: 'Negligible',
  unknown: 'Unknown',
};

export const SEVERITY_KEY_BY_VALUE: Record<Severity, SeverityKey> = {
  Critical: 'critical',
  High: 'high',
  Medium: 'medium',
  Low: 'low',
  Negligible: 'negligible',
  Unknown: 'unknown',
};

export const OUTCOMES = ['analyzed', 'pending', 'unsupported', 'failed', 'unresolved'] as const;
export type Outcome = (typeof OUTCOMES)[number];

export const DIAGNOSTIC_OUTCOMES = [...OUTCOMES, 'orphaned'] as const;
export type DiagnosticOutcome = (typeof DIAGNOSTIC_OUTCOMES)[number];

export const RESULTS = ['passed', 'failed', 'skipped', 'excepted', 'indeterminate', 'no_data'] as const;
export type Result = (typeof RESULTS)[number];

export const EVALUATION_RESULTS = ['passed', 'failed', 'skipped', 'excepted', 'other'] as const;
export type EvaluationResult = (typeof EVALUATION_RESULTS)[number];

export const EVIDENCE_STATES = ['pending', 'unavailable', 'withheld', 'disabled', 'ready'] as const;
export type EvidenceState = (typeof EVIDENCE_STATES)[number];

export const TRI_FILTERS = ['true', 'false', 'unknown'] as const;
export type TriFilter = (typeof TRI_FILTERS)[number];

export const DOMAIN_STATES = ['initializing', 'ready', 'partial', 'empty', 'stale', 'unavailable', 'blocked'] as const;
export type DomainState = (typeof DOMAIN_STATES)[number];

export type SeverityCounts = {
  critical: number;
  high: number;
  medium: number;
  low: number;
  negligible: number;
  unknown: number;
};

export type FixCounts = {
  available: number;
  unavailable: number;
  unknown: number;
};

export type FindingCounts = {
  uniqueAdvisories: number;
  packageVariants: number;
  imageFindings: number;
  exposures: number;
  affectedImages: number;
  affectedWorkloads: number;
  severity: SeverityCounts;
  fixes: FixCounts;
};

export type Coverage = {
  basis: 'observed-container-records';
  observed: number;
  analyzed: number;
  pending: number;
  unsupported: number;
  failed: number;
  unresolved: number;
  coveragePercent: number | null;
};

export type Warning = {
  code: string;
  message: string;
  count: number | null;
};

export type Meta = {
  domain: Domain;
  revision: Token;
  catalogRevision: string | null;
  state: 'ready' | 'partial' | 'empty' | 'stale';
  refreshing: boolean;
  scanAge: 'current' | 'old' | 'mixed' | 'unknown';
  lastScanAt: string | null;
  oldestScanAt: string | null;
  unknownScanTimes: number;
  lastSyncAt: string | null;
  lastSyncAttemptAt: string | null;
  generatedAt: string;
  warnings: Warning[];
};

export type ErrorCode =
  | 'invalid_request'
  | 'invalid_filter'
  | 'unauthenticated'
  | 'forbidden'
  | 'not_found'
  | 'method_not_allowed'
  | 'revision_changed'
  | 'request_too_large'
  | 'uri_too_long'
  | 'response_too_large'
  | 'rate_limited'
  | 'internal_error'
  | 'initializing'
  | 'sync_unavailable'
  | 'source_access_denied'
  | 'invalid_config'
  | 'query_timeout';

export type ErrorDetail = {
  code: ErrorCode | string;
  message: string;
  requestId: string;
};

export type ErrorResponse = {
  error: ErrorDetail;
};

export type DataResponse<T> = {
  meta: Meta;
  data: T;
};

export type Page<T> = {
  meta: Meta;
  total: number;
  limit: number;
  offset: number;
  items: T[];
};

// Vulnerability DTOs.

export type VulnerabilitySummary = {
  clusterName: string;
  counts: FindingCounts | null;
  severityChoices: SeverityCounts | null;
  coverage: Coverage;
  omittedMatches: number;
};

export type Cvss = {
  baseScore: number;
  version: string | null;
  vector: string | null;
  source: string | null;
};

export type Advisory = {
  id: Id;
  displayId: string;
  aliases: string[];
  severity: Severity;
  cvss: Cvss | null;
  packageCount: number;
  findings: number;
  affectedImages: number;
  affectedWorkloads: number;
  fixes: FixCounts;
  lastScanAt: string | null;
  conflictingEvidence: boolean;
};

export type AdvisoryDetail = Advisory & {
  description: string | null;
  references: string[];
  relatedIds: string[];
  epss: number | null;
  exploitable: boolean | null;
  previewTruncated: boolean;
};

export type Package = {
  id: Id;
  name: string;
  installedVersion: string | null;
  packageType: string | null;
  purl: string | null;
};

export type PackageVariant = {
  package: Package;
  affectedImages: number;
  affectedWorkloads: number;
  fixes: FixCounts;
  severity: Severity;
};

export type PackageDetail = {
  package: Package;
  counts: FindingCounts;
  lastScanAt: string | null;
};

export type Target = {
  id: Id;
  kind: string;
  namespace: string | null;
  name: string;
  apiGroup: string | null;
  apiVersion: string | null;
};

export type Image = {
  id: Id;
  digest: string;
  tags: string[];
  tagCount: number;
  namespaceCount: number;
  workloadCount: number;
  counts: FindingCounts;
  lastScanAt: string | null;
};

export type ImageDetail = Image & {
  platform: string | null;
  digestType: string;
  scanId: string | null;
  previewTruncated: boolean;
};

export type Workload = {
  id: Id;
  target: Target;
  containerCount: number;
  imageCount: number;
  counts: FindingCounts | null;
  coverage: Coverage;
  lastScanAt: string | null;
  associationStatus: 'verified' | 'partial' | 'unresolved';
};

export type WorkloadDetail = Workload & {
  imagePreview: string[];
  reasons: string[];
  previewTruncated: boolean;
};

export type ContainerObservation = {
  id: Id;
  workloadId: Id;
  name: string;
  containerClass: string | null;
  imageId: Id | null;
  imageReference: string | null;
  outcome: Outcome;
  associationStatus: 'verified' | 'unresolved';
  findingCount: number | null;
  reason: string | null;
  lastScanAt: string | null;
};

export type Finding = {
  id: Id;
  imageId: Id;
  advisoryId: Id;
  advisoryLabel: string;
  package: Package;
  severity: Severity;
  cvss: Cvss | null;
  fixable: boolean | null;
  fixState: string | null;
  fixedVersions: string[];
  locationCount: number;
  affectedWorkloads: number;
  conflictingEvidence: boolean;
  versionsTruncated: boolean;
  lastScanAt: string | null;
};

export type Exposure = {
  id: Id;
  workload: Target;
  containerId: Id;
  containerName: string;
  findingId: Id;
  imageId: Id;
  advisoryId: Id;
  packageId: Id;
  severity: Severity;
  inUse: boolean | null;
  lastScanAt: string | null;
};

export type Namespace = {
  id: Id;
  name: string;
  counts: FindingCounts | null;
  coverage: Coverage;
  lastScanAt: string | null;
};

export type Diagnostic = {
  id: Id;
  outcome: DiagnosticOutcome;
  target: Target | null;
  containerName: string | null;
  reason: string;
  observedAt: string | null;
  action: string | null;
};

export type Rank = {
  id: Id;
  label: string;
  groupBy: 'package' | 'image' | 'workload' | 'namespace';
  imageFindings: number;
  severity: SeverityCounts;
};

// Compliance DTOs.

export type EvaluationCounts = {
  passed: number;
  failed: number;
  skipped: number;
  excepted: number;
  other: number;
  total: number;
};

export type Score = {
  scoreSource: 'observed-controls' | 'catalog-reconstructed';
  observedScore: number | null;
  upstreamComplianceScore: number | null;
  fullyPassedPercent: number | null;
  catalogControls: number | null;
  observedControls: number;
  evaluatedControls: number;
  fullyPassedControls: number;
  failedControls: number;
  skippedOnlyControls: number;
  noDataControls: number;
  unscoredControls: number;
  failedEvaluations: number;
  failedResources: number;
  controlCoveragePercent: number | null;
};

export type EvidenceCounts = {
  ready: number;
  pending: number;
  withheld: number;
  unavailable: number;
  disabled: number;
};

export type ComplianceSummary = {
  clusterName: string;
  selectedFramework: Id | null;
  score: Score | null;
  failedBySeverity: SeverityCounts | null;
  observedResources: number;
  resourcesWithEvaluations: number;
  unmappedControlCount: number;
  evidence: EvidenceCounts;
};

export type Framework = {
  id: Id;
  name: string;
  score: Score;
  catalogRevision: string;
};

export type Control = {
  id: Id;
  name: string;
  severity: Severity;
  status: Result;
  observedScore: number | null;
  resources: EvaluationCounts;
  frameworkIds: Id[];
  remediationSummary: string | null;
};

export type ControlDetail = Control & {
  nameSource: 'scan' | 'catalog' | 'identifier';
  description: string | null;
  references: string[];
};

export type Resource = {
  id: Id;
  target: Target;
  status: Result;
  controls: EvaluationCounts;
  failedBySeverity: SeverityCounts;
  observedPassPercent: number | null;
  lastScanAt: string | null;
  evidenceState: EvidenceState;
};

export type ResourceDetail = Resource & {
  relatedTargets: Target[];
  previewTruncated: boolean;
};

export type Evaluation = {
  id: Id;
  controlId: Id;
  resource: Target;
  status: EvaluationResult;
  severity: Severity;
  subStatus: string | null;
  evidenceState: EvidenceState;
  lastScanAt: string | null;
};

export type Evidence = {
  id: Id;
  evaluationId: Id;
  ruleName: string | null;
  failedPath: string | null;
  fixPath: string | null;
  guidance: string | null;
  source: 'scan' | 'catalog' | 'reviewed-template';
  withheld: boolean;
};

export type Choice = {
  value: string;
  label: string;
};

// Operational DTOs.

export type SourceStatus = {
  resource: string;
  available: boolean;
  required: boolean;
  versionMode: 'verified' | 'revalidate' | 'disabled';
  lastInventoryAt: string | null;
  pending: number;
  errorCode: string | null;
};

export type SyncDomain = {
  domain: Domain;
  state: DomainState;
  lastSyncAt: string | null;
  lastSyncAttemptAt: string | null;
  refreshing: boolean;
  pending: number;
  intervalSeconds: number;
  warnings: Warning[];
};

export type SyncProgress = {
  active: boolean;
  phase: string;
  completed: number;
  total: number;
  percent: number;
};

export type Status = {
  generatedAt: string;
  replicaId: Id;
  profileId: Id;
  clusterName: string;
  connectionMode: 'in-cluster' | 'mounted-kubeconfig' | 'dev-local';
  operatorNamespace: string;
  kubernetesVersion: string | null;
  reachable: boolean | null;
  checkedAt: string | null;
  sources: SourceStatus[];
  domains: SyncDomain[];
  progress?: SyncProgress;
};

export type SyncStatus = {
  generatedAt: string;
  replicaId: Id;
  domains: SyncDomain[];
  sources: SourceStatus[];
  orphanedReports: number | null;
  unattributedRecords: number | null;
  progress?: SyncProgress;
};

export type SyncAccepted = {
  replicaId: Id;
  requestId: Id;
  coalesced: boolean;
  pollAfterSeconds: number;
};

export type ScanCronJob = {
  name: string;
  namespace: string;
  scanType: 'vulnerability' | 'posture' | 'other' | string;
  schedule: string;
  timeZone: string | null;
  suspend: boolean;
  active: number;
  lastScheduleTime: string | null;
  lastSuccessfulTime: string | null;
  latestJobName: string | null;
  latestJobStatus: string | null;
  latestJobReason: string | null;
  latestJobMessage: string | null;
  latestJobTime: string | null;
};

export type ScanJob = {
  name: string;
  namespace: string;
  cronJobName: string | null;
  scanType: 'vulnerability' | 'posture' | 'other' | string;
  status: 'complete' | 'failed' | 'running' | 'pending' | string;
  reason: string | null;
  message: string | null;
  createdAt: string | null;
  startTime: string | null;
  completionTime: string | null;
  durationSeconds: number | null;
  active: number;
  succeeded: number;
  failed: number;
};

export type ScanStatus = {
  generatedAt: string;
  namespace: string;
  cronJobs: ScanCronJob[];
  jobs: ScanJob[];
};

// Named response/query types.

export type VulnerabilitySummaryResponse = DataResponse<VulnerabilitySummary>;
export type AdvisoryPage = Page<Advisory>;
export type AdvisoryDetailResponse = DataResponse<AdvisoryDetail>;
export type PackageDetailResponse = DataResponse<PackageDetail>;
export type PackageVariantPage = Page<PackageVariant>;
export type ImagePage = Page<Image>;
export type ImageDetailResponse = DataResponse<ImageDetail>;
export type WorkloadPage = Page<Workload>;
export type WorkloadDetailResponse = DataResponse<WorkloadDetail>;
export type ContainerObservationPage = Page<ContainerObservation>;
export type FindingPage = Page<Finding>;
export type ExposurePage = Page<Exposure>;
export type NamespacePage = Page<Namespace>;
export type DiagnosticPage = Page<Diagnostic>;
export type RankPage = Page<Rank>;
export type ChoicePage = Page<Choice>;
export type ComplianceSummaryResponse = DataResponse<ComplianceSummary>;
export type FrameworkPage = Page<Framework>;
export type ControlPage = Page<Control>;
export type ControlDetailResponse = DataResponse<ControlDetail>;
export type ResourcePage = Page<Resource>;
export type ResourceDetailResponse = DataResponse<ResourceDetail>;
export type EvaluationPage = Page<Evaluation>;
export type EvidencePage = Page<Evidence>;

export type QueryScalar = string | number | boolean | null | undefined;
export type QueryValue = QueryScalar | ReadonlyArray<string | number>;
export type QueryParams = Record<string, QueryValue>;

export type RequestOptions = {
  signal?: AbortSignal;
  /** Bypass the in-memory GET cache for live operational polling. */
  noCache?: boolean;
};

export type InventoryFilters = {
  namespace?: string[];
  kind?: string[];
};

export type FindingFilters = InventoryFilters & {
  severity?: Severity[];
  fixable?: TriFilter;
  inUse?: TriFilter;
  search?: string;
};

export type PageParams = {
  limit?: number;
  offset?: number;
  sort?: string;
  order?: 'asc' | 'desc';
};

export type FilterDomainField =
  | { domain: 'vulnerabilities'; field: 'namespace' | 'kind' | 'severity' | 'status' }
  | { domain: 'compliance'; field: 'namespace' | 'kind' | 'severity' | 'status' | 'framework' };

export const FILTER_FIELD_CHOICES: Record<Domain, string[]> = {
  vulnerabilities: ['namespace', 'kind', 'severity', 'status'],
  compliance: ['namespace', 'kind', 'severity', 'status', 'framework'],
};

export function emptySeverityCounts(): SeverityCounts {
  return { critical: 0, high: 0, medium: 0, low: 0, negligible: 0, unknown: 0 };
}

export function emptyCoverage(): Coverage {
  return {
    basis: 'observed-container-records',
    observed: 0,
    analyzed: 0,
    pending: 0,
    unsupported: 0,
    failed: 0,
    unresolved: 0,
    coveragePercent: null,
  };
}
