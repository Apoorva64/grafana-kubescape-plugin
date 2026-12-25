package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/grafana/grafana-plugin-sdk-go/backend/tracing"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/myorg/backend/pkg/domain"
	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/query"
	"github.com/myorg/backend/pkg/store"
)

type fakeSync struct {
	accepted  bool
	coalesced bool
	retry     int
	calls     int
}

func (f *fakeSync) TriggerSync() (bool, bool, int) {
	f.calls++
	return f.accepted, f.coalesced, f.retry
}
func (f *fakeSync) ReplicaID() string { return "replica-test" }

type apiFixture struct {
	h           *Handler
	mgr         *store.Manager
	fake        *fakeSync
	ident       Identity
	admin       Identity
	viewer      Identity
	hiddenAdvID string
}

func newAPIFixture(t *testing.T) *apiFixture {
	t.Helper()
	yaml := `profileId: api-test
clusterId: cluster-api
appId: apoorva64-kubescape-app
kubeContextNamespace: default
connectionMode: in-cluster
kubescapeNamespace: kubescape
policyGeneration: "1"
namespaceCeiling: [shop, edge]
bindings:
  - role: Admin
    namespaces: [shop, edge]
    clusterScoped: true
    unrestricted: true
    operate: true
  - role: Viewer
    namespaces: [shop]
evidenceMode: sanitized
`
	p, err := policy.ParseProfileForTest([]byte(yaml), "/tmp/profile.yaml")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	scan := now.Add(-15 * time.Minute)
	const dA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	const dB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	repA := reportSpecAPI{"kubescape/rep-a", "kubescape", "rep-a", "docker.io/library/app:1", dA, []domain.RawMatch{{VulnID: "CVE-2024-0001", Namespace: "nvd", SeverityRaw: "High", ArtifactName: "openssl", ArtifactVer: "1.0", ArtifactType: "deb"}}}
	repH := reportSpecAPI{"kubescape/rep-h", "kubescape", "rep-h", "docker.io/library/hidden:1", dB, []domain.RawMatch{{VulnID: "CVE-2024-9999", Namespace: "nvd", SeverityRaw: "Critical", ArtifactName: "hiddenpkg", ArtifactVer: "1", ArtifactType: "deb"}}}
	mA, rA := repA.build(scan)
	mH, rH := repH.build(scan)
	sum := func(key, ns, targetNS, targetName, tag, digest, reportName string, refNS string) domain.SummaryRecord {
		_ = mA
		ref := domain.Reference{}
		if reportName != "" {
			ref = domain.Reference{Kind: "vulnerabilitymanifests", Namespace: refNS, Name: reportName}
		}
		return domain.SummaryRecord{Key: key, UID: "uid-" + key, RV: "1", StorageNamespace: ns, Name: key, TargetKind: "Deployment", TargetAPIGroup: "apps", TargetAPIVersion: "v1", TargetNamespace: targetNS, TargetName: targetName, ContainerName: "app", ImageIDAnnotation: tag + "@" + digest, ImageReference: tag, Platform: "linux/amd64", ScanID: "scan", Status: "ready", ScanTime: &scan, RefAll: ref, SpecValid: true}
	}
	_ = mH
	summaries := []domain.SummaryRecord{
		sum("shop/s", "shop", "shop", "web", "docker.io/library/app:1", dA, "rep-a", "kubescape"),
		sum("edge/h", "edge", "edge", "hidden", "docker.io/library/hidden:1", dB, "rep-h", "kubescape"),
	}
	vdata := domain.BuildVulnerabilitySnapshot(domain.VulnerabilityInput{ClusterID: p.ClusterID, OperatorNamespace: "kubescape", Summaries: summaries, ReportsMeta: map[string]domain.ReportMetaRecord{mA.Key: mA, mH.Key: mH}, Reports: map[string]domain.ImageReportRecord{"kubescape/rep-a": rA, "kubescape/rep-h": rH}})

	// Compliance with one failing control and sanitized evidence containing secret markers.
	cat := domain.CatalogView{Revision: "cat-rev", Controls: map[string]domain.ControlDefinition{"C-0001": {ID: "C-0001", Name: "Privileged container", Description: "desc", Remediation: "Reviewed remediation text.", References: []string{"https://kubernetes.io/docs/"}, FrameworkIDs: []string{"fw"}}}, AllControls: []string{"C-0001"}, Frameworks: []domain.FrameworkDefinition{{ID: "fw", Name: "Framework", Controls: []string{"C-0001"}, ControlNames: map[string]string{"C-0001": "Privileged container"}}}}
	csum := domain.ComplianceSummaryRecord{Key: "shop/web", UID: "uid-web", RV: "1", StorageNamespace: "shop", Name: "web", TargetKind: "Deployment", TargetAPIGroup: "apps", TargetAPIVersion: "v1", TargetNamespace: "shop", TargetName: "web", ScanTime: &scan, SpecValid: true, Controls: []domain.RawControlEvaluation{{ControlID: "C-0001", Severity: "High", Status: "failed"}}}
	wcs := domain.EvidenceScanRecord{Key: "shop/deployment-web", UID: "uid-wcs", RV: "1", StorageNamespace: "shop", Name: "deployment-web", TargetKind: "Deployment", TargetAPIGroup: "apps", TargetAPIVersion: "v1", TargetNamespace: "shop", TargetName: "web", ScanTime: &scan, SpecValid: true, Controls: []domain.RawControlEvidence{{ControlID: "C-0001", Rules: []domain.RawRuleEvidence{{RuleName: "rule-a", Paths: []domain.RawPathEvidence{{FailedPath: "spec.template.spec.containers[0].securityContext.privileged", FixPath: "spec.template.spec.containers[0].securityContext.privileged", FixValue: "MARKER-SECRET-VALUE", FixCommand: "MARKER-SECRET-COMMAND"}}}}}}}
	cdata := domain.BuildComplianceSnapshot(domain.ComplianceInput{ClusterID: p.ClusterID, Summaries: []domain.ComplianceSummaryRecord{csum}, EvidenceScans: []domain.EvidenceScanRecord{wcs}, Catalog: cat})

	mgr := store.NewManager()
	mgr.PublishVulnerabilities(&store.VulnerabilitySnapshot{Data: vdata, LastSyncAt: &now, LastSyncAttemptAt: &now, Warnings: []store.Warning{}})
	mgr.PublishCompliance(&store.ComplianceSnapshot{Data: cdata, LastSyncAt: &now, LastSyncAttemptAt: &now, Warnings: []store.Warning{}})
	orphan, unattributed := 0, 0
	mgr.PublishOps(&store.Ops{
		ReplicaID: "replica-test", ProfileID: p.ProfileID, ClusterName: "API Test", ConnectionMode: p.ConnectionMode, OperatorNamespace: p.KubescapeNamespace,
		Sources: []store.SourceStatus{{Resource: "vulnerabilitymanifestsummaries", Available: true, Required: true, VersionMode: "verified", Pending: 0}},
		Domains: map[string]store.DomainOps{
			"vulnerabilities": {State: "ready", IntervalSeconds: 60, LastSyncAt: &now, LastSyncAttemptAt: &now, Warnings: []store.Warning{{Code: "partial_data", Message: "Some visible data is partial.", Count: nil}}},
			"compliance":      {State: "ready", IntervalSeconds: 120, LastSyncAt: &now, LastSyncAttemptAt: &now, Warnings: []store.Warning{}},
		},
		OrphanedReports: &orphan, UnattributedRecords: &unattributed,
	})
	sync := &fakeSync{accepted: true, coalesced: false, retry: 2}
	f := &apiFixture{mgr: mgr, fake: sync}
	f.admin = Identity{Namespace: "default", PluginID: policy.PluginID, UserLogin: "admin", UserRole: "Admin", HasUser: true}
	f.viewer = Identity{Namespace: "default", PluginID: policy.PluginID, UserLogin: "viewer", UserRole: "Viewer", HasUser: true}
	f.ident = f.admin
	e := query.New(p, mgr)
	e.Now = func() time.Time { return now }
	f.h = NewHandler(p, e, mgr, sync, func(context.Context) Identity { return f.ident })
	// Find the hidden advisory ID for authorization tests.
	f.h.engine = e
	hidden, qerr := e.VulnerabilityAdvisories(mustScope(t, p, "Admin", nil), &query.Params{Limit: 50, Search: "CVE-2024-9999"})
	if qerr != nil || hidden.Total != 1 {
		t.Fatalf("hidden advisory fixture: %v %+v", qerr, hidden)
	}
	f.hiddenAdvID = hidden.Items[0].ID
	return f
}

func mustScope(t *testing.T, p *policy.Profile, role string, namespaces []string) *policy.Scope {
	t.Helper()
	s, err := p.ResolveScope(role, namespaces, false)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

type reportSpecAPI struct {
	key, ns, name, tag, digest string
	raw                        []domain.RawMatch
}

func (r reportSpecAPI) build(scan time.Time) (domain.ReportMetaRecord, domain.ImageReportRecord) {
	meta := domain.ReportMetaRecord{Key: r.key, UID: "uid-" + r.key, RV: "1", StorageNamespace: r.ns, Name: r.name, ImageIDAnnotation: r.tag + "@" + r.digest, ImageTag: r.tag, Platform: "linux/amd64", ScanID: "scan", Status: "ready", ScanTime: &scan}
	return meta, domain.ImageReportRecord{Meta: meta, ReportTime: &scan, PayloadPresent: true, ReportValid: true, Matches: r.raw}
}

func (f *apiFixture) do(t *testing.T, method, target string, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	if body == "" {
		req.Body = http.NoBody
		req.ContentLength = 0
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

func decodeError(t *testing.T, rec *httptest.ResponseRecorder) dtoErrorShape {
	t.Helper()
	var e dtoErrorShape
	if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil {
		t.Fatalf("decode error body %q: %v", rec.Body.String(), err)
	}
	return e
}

type dtoErrorShape struct {
	Error struct {
		Code      string `json:"code"`
		Message   string `json:"message"`
		RequestID string `json:"requestId"`
	} `json:"error"`
}

func TestAPIAuthorizationAndValidationT22T24(t *testing.T) {
	f := newAPIFixture(t)
	// Unauthenticated.
	f.ident = Identity{Namespace: "default", PluginID: policy.PluginID}
	rec := f.do(t, http.MethodGet, "/v1/vulnerabilities/summary", "")
	if rec.Code != 401 {
		t.Fatalf("unauthenticated status = %d", rec.Code)
	}
	e := decodeError(t, rec)
	if e.Error.Code != "unauthenticated" || e.Error.RequestID == "" {
		t.Fatalf("unauthenticated error: %+v", e)
	}
	if rec.Header().Get("Cache-Control") != "no-store" || !strings.HasPrefix(rec.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("headers: %v", rec.Header())
	}
	// Wrong trusted namespace / plugin.
	f.ident = f.admin
	f.ident.Namespace = "other"
	if rec := f.do(t, http.MethodGet, "/v1/vulnerabilities/summary", ""); rec.Code != 403 {
		t.Fatalf("wrong namespace status = %d", rec.Code)
	}
	f.ident = f.admin
	f.ident.PluginID = "other-plugin"
	if rec := f.do(t, http.MethodGet, "/v1/vulnerabilities/summary", ""); rec.Code != 403 {
		t.Fatalf("wrong plugin status = %d", rec.Code)
	}
	// Viewer restricted to shop; explicit unauthorized namespace fails generic 403.
	f.ident = f.viewer
	if rec := f.do(t, http.MethodGet, "/v1/vulnerabilities/summary?namespace=edge", ""); rec.Code != 403 {
		t.Fatalf("unauthorized namespace status = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := f.do(t, http.MethodGet, "/v1/vulnerabilities/summary", ""); rec.Code != 200 {
		t.Fatalf("authorized viewer summary status = %d body=%s", rec.Code, rec.Body.String())
	}
	if rec := f.do(t, http.MethodGet, "/v1/status", ""); rec.Code != 403 {
		t.Fatalf("viewer operator route status = %d", rec.Code)
	}
	// Hidden detail is a generic 404, including with stale revision.
	if rec := f.do(t, http.MethodGet, "/v1/vulnerabilities/cves/"+f.hiddenAdvID+"?revision=rev_stale", ""); rec.Code != 404 {
		t.Fatalf("hidden detail status = %d body=%s", rec.Code, rec.Body.String())
	}
	// Admin validation errors.
	f.ident = f.admin
	cases := []struct {
		target  string
		code    int
		errCode string
	}{
		{"/v1/vulnerabilities/summary?bogus=1", 400, "invalid_request"},
		{"/v1/vulnerabilities/cves?limit=50&limit=60", 400, "invalid_request"},
		{"/v1/vulnerabilities/cves?limit=0", 400, "invalid_filter"},
		{"/v1/vulnerabilities/cves?sort=bogus", 400, "invalid_filter"},
		{"/v1/vulnerabilities/cves?severity=Bogus", 400, "invalid_filter"},
		{"/v1/vulnerabilities/ranking", 400, "invalid_request"},
		{"/v1/vulnerabilities/ranking?groupBy=bogus", 400, "invalid_filter"},
		{"/v1/vulnerabilities/cves/bad!id", 400, "invalid_request"},
	}
	for _, tc := range cases {
		rec := f.do(t, http.MethodGet, tc.target, "")
		if rec.Code != tc.code {
			t.Fatalf("%s: status = %d want %d body=%s", tc.target, rec.Code, tc.code, rec.Body.String())
		}
		de := decodeError(t, rec)
		if de.Error.Code != tc.errCode {
			t.Fatalf("%s: code = %s want %s", tc.target, de.Error.Code, tc.errCode)
		}
	}
	// Method not allowed with Allow header.
	rec = f.do(t, http.MethodPost, "/v1/vulnerabilities/summary", "")
	if rec.Code != 405 || rec.Header().Get("Allow") != "GET" {
		t.Fatalf("method not allowed: status=%d allow=%q", rec.Code, rec.Header().Get("Allow"))
	}
	// Unknown route.
	if rec := f.do(t, http.MethodGet, "/v1/nope", ""); rec.Code != 404 {
		t.Fatalf("unknown route status = %d", rec.Code)
	}
	// URI too long.
	long := "/v1/vulnerabilities/summary?" + strings.Repeat("a", 9000)
	if rec := f.do(t, http.MethodGet, long, ""); rec.Code != 414 {
		t.Fatalf("uri too long status = %d", rec.Code)
	} else if decodeError(t, rec).Error.Code != "uri_too_long" {
		t.Fatalf("uri too long code")
	}
	// Error bodies never echo raw input markers.
	rec = f.do(t, http.MethodGet, "/v1/vulnerabilities/summary?search=MARKER-SECRET-QUERY!invalid", "")
	if strings.Contains(rec.Body.String(), "MARKER-SECRET") {
		t.Fatalf("error echoed raw query input: %s", rec.Body.String())
	}
}

func TestAPIRevisionAndOperatorContract(t *testing.T) {
	f := newAPIFixture(t)
	f.ident = f.admin
	// Bootstrap summary gets revision.
	rec := f.do(t, http.MethodGet, "/v1/vulnerabilities/summary", "")
	if rec.Code != 200 {
		t.Fatalf("summary status=%d body=%s", rec.Code, rec.Body.String())
	}
	var summary struct {
		Meta struct {
			Revision        string           `json:"revision"`
			State           string           `json:"state"`
			CatalogRevision *string          `json:"catalogRevision"`
			Warnings        []map[string]any `json:"warnings"`
		} `json:"meta"`
		Data struct {
			ClusterName string         `json:"clusterName"`
			Coverage    map[string]any `json:"coverage"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &summary); err != nil {
		t.Fatal(err)
	}
	if summary.Meta.Revision == "" || summary.Meta.CatalogRevision != nil || summary.Meta.Warnings == nil || summary.Data.Coverage["basis"] != "observed-container-records" {
		t.Fatalf("summary contract: %+v", summary)
	}
	rev := summary.Meta.Revision
	// Matching revision accepted.
	rec = f.do(t, http.MethodGet, "/v1/vulnerabilities/cves?revision="+url.QueryEscape(rev), "")
	if rec.Code != 200 {
		t.Fatalf("matching revision status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Stale revision 409 with no row data.
	rec = f.do(t, http.MethodGet, "/v1/vulnerabilities/cves?revision=rev_old", "")
	if rec.Code != 409 {
		t.Fatalf("stale revision status=%d", rec.Code)
	}
	de := decodeError(t, rec)
	if de.Error.Code != "revision_changed" {
		t.Fatalf("revision error: %+v", de)
	}
	var raw map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &raw)
	if len(raw) != 1 || raw["error"] == nil {
		t.Fatalf("revision conflict leaked data: %v", raw)
	}
	// Compliance summary nullable contract.
	rec = f.do(t, http.MethodGet, "/v1/compliance/summary", "")
	if rec.Code != 200 {
		t.Fatalf("compliance summary status=%d body=%s", rec.Code, rec.Body.String())
	}
	var cmap map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &cmap); err != nil {
		t.Fatal(err)
	}
	data := cmap["data"].(map[string]any)
	if data["selectedFramework"] != nil {
		t.Fatalf("selectedFramework should be null: %v", data["selectedFramework"])
	}
	score := data["score"].(map[string]any)
	if score["upstreamComplianceScore"] != nil {
		t.Fatalf("upstreamComplianceScore must be null: %v", score)
	}
	if _, ok := score["observedScore"]; !ok {
		t.Fatal("observedScore key missing")
	}
	// Operator status and sync raw objects.
	rec = f.do(t, http.MethodGet, "/v1/status", "")
	if rec.Code != 200 {
		t.Fatalf("status status=%d", rec.Code)
	}
	var status map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &status)
	if status["replicaId"] != "replica-test" || status["profileId"] != "api-test" || status["sources"] == nil || status["domains"] == nil || status["meta"] != nil || status["progress"] == nil {
		t.Fatalf("status shape: %v", status)
	}
	rec = f.do(t, http.MethodGet, "/v1/sync", "")
	if rec.Code != 200 {
		t.Fatalf("sync status=%d", rec.Code)
	}
	var syncStatus map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &syncStatus)
	for _, k := range []string{"generatedAt", "replicaId", "domains", "sources", "orphanedReports", "unattributedRecords", "progress"} {
		if _, ok := syncStatus[k]; !ok {
			t.Fatalf("sync missing key %s: %v", k, syncStatus)
		}
	}
	// Filters response.
	rec = f.do(t, http.MethodGet, "/v1/filters?domain=vulnerabilities&field=severity", "")
	if rec.Code != 200 {
		t.Fatalf("filters status=%d body=%s", rec.Code, rec.Body.String())
	}
	var fp struct {
		Total int              `json:"total"`
		Items []map[string]any `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &fp)
	if fp.Total != 6 || len(fp.Items) != 6 {
		t.Fatalf("filters severity choices: %+v", fp)
	}
	// POST /sync accepted.
	f.fake.calls = 0
	rec = f.do(t, http.MethodPost, "/v1/sync", "{}")
	if rec.Code != 202 || f.fake.calls != 1 {
		t.Fatalf("sync post status=%d calls=%d body=%s", rec.Code, f.fake.calls, rec.Body.String())
	}
	var accepted map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &accepted)
	if accepted["replicaId"] != "replica-test" || accepted["requestId"] == "" || accepted["coalesced"] != false || accepted["pollAfterSeconds"].(float64) != 2 {
		t.Fatalf("sync accepted: %v", accepted)
	}
	// Invalid/oversized sync bodies.
	if rec := f.do(t, http.MethodPost, "/v1/sync", ""); rec.Code != 400 {
		t.Fatalf("empty sync body status=%d", rec.Code)
	}
	if rec := f.do(t, http.MethodPost, "/v1/sync", `{"extra":1}`); rec.Code != 400 {
		t.Fatalf("non-empty sync body status=%d", rec.Code)
	}
	if rec := f.do(t, http.MethodPost, "/v1/sync", strings.Repeat("x", 2000)); rec.Code != 413 {
		t.Fatalf("oversized sync body status=%d", rec.Code)
	}
	// Rate-limited trigger.
	f.fake.accepted = false
	f.fake.retry = 7
	rec = f.do(t, http.MethodPost, "/v1/sync", "{}")
	if rec.Code != 429 || rec.Header().Get("Retry-After") != "7" {
		t.Fatalf("rate limited sync: status=%d retry=%q", rec.Code, rec.Header().Get("Retry-After"))
	}
	// Viewer cannot trigger sync.
	f.ident = f.viewer
	if rec := f.do(t, http.MethodPost, "/v1/sync", "{}"); rec.Code != 403 {
		t.Fatalf("viewer sync status=%d", rec.Code)
	}
}

func TestAPIEvidenceSanitizationT28(t *testing.T) {
	f := newAPIFixture(t)
	f.ident = f.admin
	rec := f.do(t, http.MethodGet, "/v1/compliance/evaluations?status=failed", "")
	if rec.Code != 200 {
		t.Fatalf("evaluations status=%d body=%s", rec.Code, rec.Body.String())
	}
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &page); err != nil || len(page.Items) != 1 {
		t.Fatalf("evaluation page: %v %+v", err, page)
	}
	rec = f.do(t, http.MethodGet, "/v1/compliance/evaluations/"+page.Items[0].ID+"/evidence", "")
	if rec.Code != 200 {
		t.Fatalf("evidence status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := rec.Body.String()
	if strings.Contains(body, "MARKER-SECRET") {
		t.Fatalf("raw fix value or command leaked to API: %s", body)
	}
	if !strings.Contains(body, "Reviewed remediation text.") {
		t.Fatalf("reviewed catalog guidance missing: %s", body)
	}
	// Status/sync responses also contain no secret markers.
	for _, path := range []string{"/v1/status", "/v1/sync", "/v1/vulnerabilities/summary", "/v1/compliance/summary"} {
		rec := f.do(t, http.MethodGet, path, "")
		if strings.Contains(rec.Body.String(), "MARKER-SECRET") {
			t.Fatalf("secret marker leaked in %s: %s", path, rec.Body.String())
		}
	}
}

var _ = bytes.MinRead

func TestAuthorizationDenialAuditIncludesRoleAndReason(t *testing.T) {
	f := newAPIFixture(t)
	type captured struct {
		event, outcome string
		fields         AuditFields
	}
	var events []captured
	f.h.SetAudit(func(event, outcome string, fields AuditFields) {
		events = append(events, captured{event: event, outcome: outcome, fields: fields})
	})

	// Role not present in bindings.
	f.ident = Identity{Namespace: "default", PluginID: policy.PluginID, UserLogin: "super", UserRole: "GrafanaAdmin", HasUser: true}
	rec := f.do(t, http.MethodGet, "/v1/vulnerabilities/summary", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("unbound role status = %d", rec.Code)
	}
	if len(events) != 1 || events[0].outcome != "scope" || events[0].fields.Role != "GrafanaAdmin" || events[0].fields.DenialReason != "role_not_bound" {
		t.Fatalf("scope denial audit = %+v", events)
	}

	// Context mismatch must still identify the caller role and namespaces.
	events = nil
	f.ident = Identity{Namespace: "other", PluginID: policy.PluginID, UserLogin: "admin", UserRole: "Admin", HasUser: true}
	rec = f.do(t, http.MethodGet, "/v1/vulnerabilities/summary", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("context mismatch status = %d", rec.Code)
	}
	if len(events) != 1 || events[0].outcome != "context_mismatch" || events[0].fields.Role != "Admin" || events[0].fields.ContextNamespace != "other" || events[0].fields.ExpectedKubeContextNamespace != "default" {
		t.Fatalf("context denial audit = %+v", events)
	}

	// Missing namespace grant includes safe fixed reason.
	events = nil
	f.ident = f.viewer
	rec = f.do(t, http.MethodGet, "/v1/vulnerabilities/summary?namespace=edge", "")
	if rec.Code != http.StatusForbidden {
		t.Fatalf("viewer namespace status = %d", rec.Code)
	}
	if len(events) != 1 || events[0].fields.Role != "Viewer" || events[0].fields.DenialReason != "requested_namespace_not_granted" {
		t.Fatalf("namespace denial audit = %+v", events)
	}
}

func TestAPITracingSpans(t *testing.T) {
	recorder := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))
	previous := otel.GetTracerProvider()
	otel.SetTracerProvider(tp)
	tracing.InitDefaultTracer(otel.Tracer("api-test"))
	t.Cleanup(func() {
		_ = tp.Shutdown(context.Background())
		otel.SetTracerProvider(previous)
		tracing.InitDefaultTracer(otel.Tracer("noop"))
	})

	f := newAPIFixture(t)
	rec := f.do(t, http.MethodGet, "/v1/vulnerabilities/summary?namespace=shop", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("summary status = %d body=%s", rec.Code, rec.Body.String())
	}

	ended := recorder.Ended()
	byName := map[string]sdktrace.ReadOnlySpan{}
	for _, span := range ended {
		if _, exists := byName[span.Name()]; !exists {
			byName[span.Name()] = span
		}
	}
	requestSpan := byName["kubescape.api.request"]
	querySpan := byName["kubescape.query"]
	var prepareSpan sdktrace.ReadOnlySpan
	for _, span := range ended {
		if span.Name() == "kubescape.query.prepare" && span.Parent().SpanID() == querySpan.SpanContext().SpanID() {
			prepareSpan = span
			break
		}
	}
	if requestSpan == nil || querySpan == nil || prepareSpan == nil {
		t.Fatalf("missing spans: %v", namesOf(ended))
	}
	attrs := map[string]string{}
	for _, kv := range requestSpan.Attributes() {
		attrs[string(kv.Key)] = kv.Value.String()
	}
	if attrs["http.request.method"] != http.MethodGet || attrs["kubescape.route"] != routeVulnSummary ||
		attrs["kubescape.domain"] != "vulnerabilities" || attrs["kubescape.authz.result"] != "allowed" ||
		attrs["http.response.status_code"] != "200" {
		t.Fatalf("request span attrs = %+v", attrs)
	}
	queryAttrs := map[string]string{}
	for _, kv := range querySpan.Attributes() {
		queryAttrs[string(kv.Key)] = kv.Value.String()
	}
	if queryAttrs["kubescape.route"] != routeVulnSummary || queryAttrs["kubescape.query.result"] != "ok" {
		t.Fatalf("query span attrs = %+v", queryAttrs)
	}
	if querySpan.Parent().SpanID() != requestSpan.SpanContext().SpanID() {
		t.Fatalf("query span parent = %s, want request span %s", querySpan.Parent().SpanID(), requestSpan.SpanContext().SpanID())
	}
	if prepareSpan.Parent().SpanID() != querySpan.SpanContext().SpanID() {
		t.Fatalf("prepare span parent = %s, want query span %s", prepareSpan.Parent().SpanID(), querySpan.SpanContext().SpanID())
	}
	for _, span := range ended {
		for _, kv := range span.Attributes() {
			if strings.Contains(kv.Value.String(), "shop") {
				t.Fatalf("span %q leaked raw namespace value in attribute %q", span.Name(), kv.Key)
			}
		}
	}
}

func namesOf(spans []sdktrace.ReadOnlySpan) []string {
	names := make([]string, 0, len(spans))
	for _, span := range spans {
		names = append(names, span.Name())
	}
	return names
}

func TestAPIPackageDetailRoute(t *testing.T) {
	f := newAPIFixture(t)
	rec := f.do(t, http.MethodGet, "/v1/vulnerabilities/findings", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("findings status = %d body=%s", rec.Code, rec.Body.String())
	}
	var findings struct {
		Items []struct {
			Package struct {
				ID string `json:"id"`
			} `json:"package"`
		} `json:"items"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &findings); err != nil || len(findings.Items) == 0 || findings.Items[0].Package.ID == "" {
		t.Fatalf("findings fixture: %v %s", err, rec.Body.String())
	}
	packageID := findings.Items[0].Package.ID
	rec = f.do(t, http.MethodGet, "/v1/vulnerabilities/packages/"+packageID, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("package detail status = %d body=%s", rec.Code, rec.Body.String())
	}
	var detail struct {
		Data struct {
			Package struct {
				ID string `json:"id"`
			} `json:"package"`
			Counts map[string]any `json:"counts"`
		} `json:"data"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil || detail.Data.Package.ID != packageID || detail.Data.Counts == nil {
		t.Fatalf("package detail shape: %v %s", err, rec.Body.String())
	}
	rec = f.do(t, http.MethodGet, "/v1/vulnerabilities/packages/pkg_missing", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("missing package status = %d body=%s", rec.Code, rec.Body.String())
	}
}
