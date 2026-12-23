package query

import (
	"testing"
	"time"

	"github.com/myorg/backend/pkg/domain"
	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/store"
)

func testProfile(t *testing.T, ceiling []string, bindings []policy.Binding) *policy.Profile {
	t.Helper()
	p := &policy.Profile{
		ProfileID: "test-profile", ClusterID: "cluster-test", AppID: policy.PluginID,
		KubeContextNamespace: "default", ConnectionMode: policy.ConnectionInCluster,
		KubescapeNamespace: "kubescape", DisplayName: "Test Cluster",
		PolicyGeneration: "1", NamespaceCeiling: ceiling, Bindings: bindings,
		EvidenceMode: policy.EvidenceModeSanitized, Sync: policy.DefaultSyncConfig(), Limits: policy.DefaultLimitsConfig(),
	}
	if err := p.Validate(); err != nil {
		t.Fatalf("invalid test profile: %v", err)
	}
	return p
}

func adminProfile(t *testing.T, namespaces ...string) *policy.Profile {
	t.Helper()
	if len(namespaces) == 0 {
		namespaces = []string{"shop", "edge"}
	}
	return testProfile(t, namespaces, []policy.Binding{{
		Role: "Admin", Namespaces: namespaces, ClusterScoped: true, Unrestricted: true, Operate: true,
	}, {
		Role: "Viewer", Namespaces: namespaces[:1],
	}})
}

func fixedNow() time.Time { return time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC) }

func publishVulnSnapshot(mgr *store.Manager, p *policy.Profile, data domain.VulnerabilityData, now time.Time, partial bool) {
	snap := &store.VulnerabilitySnapshot{Data: data, Partial: partial, LastSyncAt: &now, LastSyncAttemptAt: &now, Warnings: []store.Warning{}}
	mgr.PublishVulnerabilities(snap)
	zero := 0
	mgr.PublishOps(&store.Ops{
		ReplicaID: "replica-test", ProfileID: p.ProfileID, ClusterName: p.DisplayName,
		ConnectionMode: p.ConnectionMode, OperatorNamespace: p.KubescapeNamespace,
		Sources: []store.SourceStatus{}, OrphanedReports: &zero, UnattributedRecords: &zero,
		Domains: map[string]store.DomainOps{
			"vulnerabilities": {State: "ready", LastSyncAt: &now, LastSyncAttemptAt: &now, IntervalSeconds: 60, Warnings: []store.Warning{}},
			"compliance":      {State: "ready", LastSyncAt: &now, LastSyncAttemptAt: &now, IntervalSeconds: 120, Warnings: []store.Warning{}},
		},
	})
}

func publishComplianceSnapshot(mgr *store.Manager, p *policy.Profile, data domain.ComplianceData, now time.Time, partial bool) {
	snap := &store.ComplianceSnapshot{Data: data, Partial: partial, LastSyncAt: &now, LastSyncAttemptAt: &now, Warnings: []store.Warning{}}
	mgr.PublishCompliance(snap)
	zero := 0
	mgr.PublishOps(&store.Ops{
		ReplicaID: "replica-test", ProfileID: p.ProfileID, ClusterName: p.DisplayName,
		ConnectionMode: p.ConnectionMode, OperatorNamespace: p.KubescapeNamespace,
		Sources: []store.SourceStatus{}, OrphanedReports: &zero, UnattributedRecords: &zero,
		Domains: map[string]store.DomainOps{
			"vulnerabilities": {State: "ready", LastSyncAt: &now, LastSyncAttemptAt: &now, IntervalSeconds: 60, Warnings: []store.Warning{}},
			"compliance":      {State: "ready", LastSyncAt: &now, LastSyncAttemptAt: &now, IntervalSeconds: 120, Warnings: []store.Warning{}},
		},
	})
}

type summarySpec struct {
	key        string
	ns, name   string
	kind       string
	apiGroup   string
	targetNS   string
	targetName string
	container  string
	tag        string
	imageID    string
	platform   string
	scanID     string
	status     string
	scanTime   time.Time
	refAll     domain.Reference
	refRel     domain.Reference
}

func makeSummary(sp summarySpec) domain.SummaryRecord {
	if sp.kind == "" {
		sp.kind = "Deployment"
	}
	if sp.apiGroup == "" {
		sp.apiGroup = "apps"
	}
	if sp.status == "" {
		sp.status = "ready"
	}
	if sp.container == "" {
		sp.container = "main"
	}
	if sp.targetNS == "" {
		sp.targetNS = sp.ns
	}
	if sp.targetName == "" {
		sp.targetName = sp.name
	}
	if sp.platform == "" {
		sp.platform = "linux/amd64"
	}
	t := sp.scanTime
	return domain.SummaryRecord{
		Key: sp.key, UID: "uid-" + sp.key, RV: "1", StorageNamespace: sp.ns, Name: sp.name,
		TargetKind: sp.kind, TargetAPIGroup: sp.apiGroup, TargetAPIVersion: "v1",
		TargetNamespace: sp.targetNS, TargetName: sp.targetName, ContainerName: sp.container,
		ImageIDAnnotation: sp.imageID, ImageReference: sp.tag, Platform: sp.platform,
		ScanID: sp.scanID, Status: sp.status, ToolVersion: "v1.55.0", ScanTime: &t,
		RefAll: sp.refAll, RefRelevant: sp.refRel, SpecValid: true,
	}
}

type reportSpec struct {
	key       string
	storageNS string
	name      string
	digest    string
	tag       string
	platform  string
	scanID    string
	scanTime  time.Time
	distro    string
	raw       []domain.RawMatch
	partial   bool
	ignored   int
}

func makeReport(rp reportSpec) (domain.ReportMetaRecord, domain.ImageReportRecord) {
	imageID := rp.tag
	if imageID != "" {
		imageID = imageID + "@" + rp.digest
	} else {
		imageID = "docker.io/library/test@" + rp.digest
	}
	t := rp.scanTime
	meta := domain.ReportMetaRecord{
		Key: rp.key, UID: "uid-" + rp.key, RV: "1", StorageNamespace: rp.storageNS,
		Name: rp.name, ImageIDAnnotation: imageID, ImageTag: rp.tag,
		Platform: rp.platform, ScanID: rp.scanID, Status: "ready", ToolVersion: "v1.55.0",
		ScanTime: &t,
	}
	rec := domain.ImageReportRecord{
		Meta: meta, ReportTime: &t, PayloadPresent: true, ReportValid: true,
		Partial: rp.partial, OmittedMatches: 0, IgnoredCount: rp.ignored, Distro: rp.distro, Matches: rp.raw,
	}
	return meta, rec
}

func buildVulnData(p *policy.Profile, summaries []domain.SummaryRecord, reports []reportSpec) domain.VulnerabilityData {
	metas := map[string]domain.ReportMetaRecord{}
	reportMap := map[string]domain.ImageReportRecord{}
	for _, r := range reports {
		m, rec := makeReport(r)
		metas[m.Key] = m
		reportMap[m.Key] = rec
	}
	return domain.BuildVulnerabilitySnapshot(domain.VulnerabilityInput{
		ClusterID: p.ClusterID, OperatorNamespace: p.KubescapeNamespace,
		Summaries: summaries, ReportsMeta: metas, Reports: reportMap,
	})
}

const digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
const digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
const digestC = "sha256:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
