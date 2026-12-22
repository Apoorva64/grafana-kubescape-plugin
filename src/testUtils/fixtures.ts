import {
  Advisory,
  AdvisoryPage,
  ComplianceSummary,
  ComplianceSummaryResponse,
  Control,
  ControlPage,
  Evaluation,
  EvaluationPage,
  Framework,
  FrameworkPage,
  Image,
  ImagePage,
  Meta,
  Namespace,
  NamespacePage,
  Score,
  SeverityCounts,
  VulnerabilitySummary,
  VulnerabilitySummaryResponse,
  Workload,
  WorkloadPage,
} from '../api/types';

export const severityNone: SeverityCounts = {
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  negligible: 0,
  unknown: 0,
};

export const severityOneEach: SeverityCounts = {
  critical: 1,
  high: 1,
  medium: 1,
  low: 0,
  negligible: 0,
  unknown: 0,
};

export function makeMeta(overrides: Partial<Meta> = {}): Meta {
  return {
    domain: 'vulnerabilities',
    revision: 'rev-1',
    catalogRevision: null,
    state: 'ready',
    refreshing: false,
    scanAge: 'current',
    lastScanAt: '2026-12-22T11:45:00Z',
    oldestScanAt: '2026-12-22T10:00:00Z',
    unknownScanTimes: 0,
    lastSyncAt: '2026-12-22T12:00:00Z',
    lastSyncAttemptAt: '2026-12-22T11:59:57Z',
    generatedAt: '2026-12-22T12:00:05Z',
    warnings: [],
    ...overrides,
  };
}

export function makeVulnSummary(overrides: Partial<VulnerabilitySummary> = {}): VulnerabilitySummary {
  return {
    clusterName: 'demo',
    counts: {
      uniqueAdvisories: 2,
      packageVariants: 3,
      imageFindings: 3,
      exposures: 5,
      affectedImages: 2,
      affectedWorkloads: 3,
      severity: severityOneEach,
      fixes: { available: 1, unavailable: 1, unknown: 1 },
    },
    severityChoices: severityOneEach,
    coverage: {
      basis: 'observed-container-records',
      observed: 3,
      analyzed: 3,
      pending: 0,
      unsupported: 0,
      failed: 0,
      unresolved: 0,
      coveragePercent: 100,
    },
    omittedMatches: 0,
    ...overrides,
  };
}

export function makeVulnSummaryResponse(
  summary: VulnerabilitySummary = makeVulnSummary(),
  meta: Meta = makeMeta()
): VulnerabilitySummaryResponse {
  return { meta, data: summary };
}

export function makeAdvisory(overrides: Partial<Advisory> = {}): Advisory {
  return {
    id: 'ADV-1',
    displayId: 'ADV-1',
    aliases: [],
    severity: 'Critical',
    cvss: { baseScore: 9.8, version: '3.1', vector: 'CVSS:3.1/AV:N', source: 'test' },
    packageCount: 2,
    findings: 2,
    affectedImages: 2,
    affectedWorkloads: 3,
    fixes: { available: 1, unavailable: 0, unknown: 1 },
    lastScanAt: '2026-12-22T11:45:00Z',
    conflictingEvidence: false,
    ...overrides,
  };
}

export function makeAdvisoryPage(meta: Meta = makeMeta(), items: Advisory[] = [makeAdvisory()]): AdvisoryPage {
  return { meta, total: items.length, limit: 50, offset: 0, items };
}

export function makeWorkload(overrides: Partial<Workload> = {}): Workload {
  return {
    id: 'wl-1',
    target: {
      id: 'target-1',
      kind: 'Deployment',
      namespace: 'shop',
      name: 'frontend',
      apiGroup: 'apps',
      apiVersion: 'v1',
    },
    containerCount: 1,
    imageCount: 1,
    counts: {
      uniqueAdvisories: 1,
      packageVariants: 1,
      imageFindings: 1,
      exposures: 1,
      affectedImages: 1,
      affectedWorkloads: 1,
      severity: { ...severityNone, critical: 1 },
      fixes: { available: 1, unavailable: 0, unknown: 0 },
    },
    coverage: {
      basis: 'observed-container-records',
      observed: 1,
      analyzed: 1,
      pending: 0,
      unsupported: 0,
      failed: 0,
      unresolved: 0,
      coveragePercent: 100,
    },
    lastScanAt: '2026-12-22T11:45:00Z',
    associationStatus: 'verified',
    ...overrides,
  };
}

export function makeWorkloadPage(meta: Meta = makeMeta(), items: Workload[] = [makeWorkload()]): WorkloadPage {
  return { meta, total: items.length, limit: 50, offset: 0, items };
}

export function makeImage(overrides: Partial<Image> = {}): Image {
  return {
    id: 'img-1',
    digest: 'sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef',
    tags: ['nginx:latest'],
    tagCount: 1,
    namespaceCount: 1,
    workloadCount: 1,
    counts: {
      uniqueAdvisories: 1,
      packageVariants: 1,
      imageFindings: 1,
      exposures: 1,
      affectedImages: 1,
      affectedWorkloads: 1,
      severity: { ...severityNone, critical: 1 },
      fixes: { available: 1, unavailable: 0, unknown: 0 },
    },
    lastScanAt: '2026-12-22T11:45:00Z',
    ...overrides,
  };
}

export function makeImagePage(meta: Meta = makeMeta(), items: Image[] = [makeImage()]): ImagePage {
  return { meta, total: items.length, limit: 50, offset: 0, items };
}

export function makeNamespace(overrides: Partial<Namespace> = {}): Namespace {
  return {
    id: 'ns-1',
    name: 'shop',
    counts: makeWorkload().counts,
    coverage: makeWorkload().coverage,
    lastScanAt: '2026-12-22T11:45:00Z',
    ...overrides,
  };
}

export function makeNamespacePage(meta: Meta = makeMeta(), items: Namespace[] = [makeNamespace()]): NamespacePage {
  return { meta, total: items.length, limit: 50, offset: 0, items };
}

export function makeScore(overrides: Partial<Score> = {}): Score {
  return {
    scoreSource: 'catalog-reconstructed',
    observedScore: 80,
    upstreamComplianceScore: null,
    fullyPassedPercent: 0,
    catalogControls: 26,
    observedControls: 1,
    evaluatedControls: 1,
    fullyPassedControls: 0,
    failedControls: 1,
    skippedOnlyControls: 0,
    noDataControls: 25,
    unscoredControls: 25,
    failedEvaluations: 2,
    failedResources: 2,
    controlCoveragePercent: 3.85,
    ...overrides,
  };
}

export function makeComplianceSummary(overrides: Partial<ComplianceSummary> = {}): ComplianceSummary {
  return {
    clusterName: 'demo',
    selectedFramework: null,
    score: makeScore(),
    failedBySeverity: { ...severityNone, high: 2 },
    observedResources: 11,
    resourcesWithEvaluations: 10,
    unmappedControlCount: 0,
    evidence: { ready: 1, pending: 1, withheld: 0, unavailable: 0, disabled: 0 },
    ...overrides,
  };
}

export function makeComplianceSummaryResponse(
  summary: ComplianceSummary = makeComplianceSummary(),
  meta: Meta = makeMeta({ domain: 'compliance', revision: 'comp-1', catalogRevision: '87c3605d' })
): ComplianceSummaryResponse {
  return { meta, data: summary };
}

export function makeFramework(overrides: Partial<Framework> = {}): Framework {
  return {
    id: 'nsaframework',
    name: 'NSA',
    score: makeScore(),
    catalogRevision: '87c3605d0c85901a734eb5ae43152c85bcaf4ecb',
    ...overrides,
  };
}

export function makeFrameworkPage(
  meta: Meta = makeMeta({ domain: 'compliance', revision: 'comp-1' }),
  items: Framework[] = [makeFramework()]
): FrameworkPage {
  return { meta, total: items.length, limit: 50, offset: 0, items };
}

export function makeControl(overrides: Partial<Control> = {}): Control {
  return {
    id: 'C-0057',
    name: 'Privileged container',
    severity: 'High',
    status: 'failed',
    observedScore: 80,
    resources: { passed: 8, failed: 2, skipped: 0, excepted: 0, other: 0, total: 10 },
    frameworkIds: ['nsaframework'],
    remediationSummary: 'Avoid privileged containers.',
    ...overrides,
  };
}

export function makeControlPage(
  meta: Meta = makeMeta({ domain: 'compliance', revision: 'comp-1' }),
  items: Control[] = [makeControl()]
): ControlPage {
  return { meta, total: items.length, limit: 50, offset: 0, items };
}

export function makeEvaluation(overrides: Partial<Evaluation> = {}): Evaluation {
  return {
    id: 'eval-1',
    controlId: 'C-0057',
    resource: {
      id: 'res-1',
      kind: 'Deployment',
      namespace: 'shop',
      name: 'frontend',
      apiGroup: 'apps',
      apiVersion: 'v1',
    },
    status: 'failed',
    severity: 'High',
    subStatus: 'failed',
    evidenceState: 'ready',
    lastScanAt: '2026-12-22T11:45:00Z',
    ...overrides,
  };
}

export function makeEvaluationPage(
  meta: Meta = makeMeta({ domain: 'compliance', revision: 'comp-1' }),
  items: Evaluation[] = [makeEvaluation()]
): EvaluationPage {
  return { meta, total: items.length, limit: 50, offset: 0, items };
}

export function makeChoicePage(items: Array<{ value: string; label: string }> = [], meta: Meta = makeMeta()) {
  return { meta, total: items.length, limit: 50, offset: 0, items };
}
