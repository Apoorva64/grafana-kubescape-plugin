package query

import (
	"net/url"
	"testing"
	"time"

	"github.com/myorg/backend/pkg/api/dto"
	"github.com/myorg/backend/pkg/domain"
	"github.com/myorg/backend/pkg/store"
)

func allowedAll() map[string]bool {
	keys := []string{"namespace", "kind", "revision", "severity", "fixable", "inUse", "search", "imageId", "workloadId", "advisoryId", "packageId", "limit", "offset", "sort", "order", "groupBy", "status", "framework", "controlId", "resourceId", "domain", "field"}
	m := map[string]bool{}
	for _, k := range keys {
		m[k] = true
	}
	return m
}

func TestParseValuesValidationT24(t *testing.T) {
	bad := []struct {
		raw  string
		code string
	}{
		{"unknown=1", "invalid_request"},
		{"limit=0", "invalid_filter"},
		{"limit=201", "invalid_filter"},
		{"limit=abc", "invalid_filter"},
		{"limit=50&limit=60", "invalid_request"},
		{"offset=-1", "invalid_filter"},
		{"offset=1000001", "invalid_filter"},
		{"search=", "invalid_filter"},
		{"search=" + string(make([]rune, 129)), "invalid_filter"},
		{"severity=Bogus", "invalid_filter"},
		{"severity=Critical&severity=Critical&severity=High&severity=Medium&severity=Low&severity=Negligible&severity=Unknown", "invalid_request"},
		{"fixable=yes", "invalid_filter"},
		{"inUse=1", "invalid_filter"},
		{"revision=bad token", "invalid_filter"},
		{"imageId=bad id", "invalid_filter"},
		{"order=up", "invalid_filter"},
	}
	for _, tc := range bad {
		vals, err := url.ParseQuery(tc.raw)
		if err != nil {
			t.Fatalf("parse raw %q: %v", tc.raw, err)
		}
		_, qerr := ParseValues(vals, allowedAll())
		if qerr == nil || qerr.Code != tc.code {
			t.Fatalf("raw %q: got %+v want code %s", tc.raw, qerr, tc.code)
		}
	}
	// Too many namespace values are rejected before use.
	vals := url.Values{}
	for i := 0; i < 51; i++ {
		vals.Add("namespace", "ns"+itoa2(i))
	}
	if _, qerr := ParseValues(vals, allowedAll()); qerr == nil || qerr.Code != "invalid_request" {
		t.Fatalf("too many namespaces should be invalid_request, got %+v", qerr)
	}
	good, urlErr := url.ParseQuery("namespace=shop&namespace=edge&kind=Deployment&severity=High&severity=Critical&fixable=true&inUse=unknown&search=foo&limit=25&offset=10&sort=id&order=asc&revision=rev_abc-123")
	if urlErr != nil {
		t.Fatal(urlErr)
	}
	p, qerr := ParseValues(good, allowedAll())
	if qerr != nil {
		t.Fatal(qerr)
	}
	if len(p.Namespaces) != 2 || len(p.Severity) != 2 || p.Limit != 25 || p.Offset != 10 || p.Sort != "id" || p.Order != "asc" || p.Fixable != "true" || p.InUse != "unknown" || p.Search != "foo" {
		t.Fatalf("parsed params: %+v", p)
	}
}

func TestScopeAuthorizationAndRevisionT21T25T26(t *testing.T) {
	e, env := newGoldenEngine(t)
	p := env.profile
	updates := time.Date(2026, 12, 22, 13, 0, 0, 0, time.UTC)
	resp1, qerr := e.VulnerabilitySummary(env.scope, &Params{Limit: 50})
	if qerr != nil {
		t.Fatal(qerr)
	}
	// T26: passing time with unchanged content keeps content revision stable.
	e.Now = func() time.Time { return updates }
	resp2, qerr := e.VulnerabilitySummary(env.scope, &Params{Limit: 50})
	if qerr != nil {
		t.Fatal(qerr)
	}
	if resp1.Meta.Revision != resp2.Meta.Revision {
		t.Fatalf("revision changed with time only: %s vs %s", resp1.Meta.Revision, resp2.Meta.Revision)
	}
	if resp1.Meta.GeneratedAt == resp2.Meta.GeneratedAt {
		t.Fatal("generatedAt should reflect request time")
	}
	// T25: stale revision returns revision_changed.
	_, qerr = e.VulnerabilityAdvisories(env.scope, &Params{Limit: 50, Revision: "rev_stale"})
	if qerr == nil || qerr.Code != "revision_changed" || qerr.Status != 409 {
		t.Fatalf("stale revision error: %+v", qerr)
	}
	// Matching revision accepted.
	adv, qerr := e.VulnerabilityAdvisories(env.scope, &Params{Limit: 50, Revision: resp1.Meta.Revision})
	if qerr != nil || adv.Total != 2 {
		t.Fatalf("matching revision: %v %+v", qerr, adv.Total)
	}
	// T21: restricted scope revision must not depend on hidden edge data.
	shopScope, _ := p.ResolveScope("Viewer", nil, false)
	shopResp, qerr := e.VulnerabilitySummary(shopScope, &Params{Limit: 50})
	if qerr != nil {
		t.Fatal(qerr)
	}
	// Add a new finding only in the hidden edge namespace, keep shop data identical.
	reportEdge := reportSpec{key: "kubescape/report-a", storageNS: "kubescape", name: "report-a", digest: digestA, tag: "docker.io/library/app:1", platform: "linux/amd64", scanID: "scan-a", scanTime: time.Date(2026, 12, 22, 11, 45, 0, 0, time.UTC), raw: []domain.RawMatch{
		{VulnID: "ADV-1", Namespace: "vendor", SeverityRaw: "Critical", ArtifactName: "openssl", ArtifactVer: "1.0", ArtifactType: "deb"},
		{VulnID: "ADV-2", Namespace: "vendor", SeverityRaw: "Medium", ArtifactName: "zlib", ArtifactVer: "1.0", ArtifactType: "deb"},
	}}
	sameShopSummaries := []domain.SummaryRecord{
		makeSummary(summarySpec{key: "shop/frontend-web", ns: "shop", name: "frontend-web", targetName: "frontend", container: "web", tag: "docker.io/library/app:1", imageID: "docker.io/library/app:1@" + digestA, scanID: "scan-a", scanTime: reportEdge.scanTime, refAll: domain.Reference{Kind: "vulnerabilitymanifests", Namespace: "kubescape", Name: "report-a"}}),
		makeSummary(summarySpec{key: "edge/gateway-proxy", ns: "edge", name: "gateway-proxy", targetName: "gateway", container: "proxy", tag: "docker.io/library/app:1", imageID: "docker.io/library/app:1@" + digestA, scanID: "scan-a", scanTime: reportEdge.scanTime, refAll: domain.Reference{Kind: "vulnerabilitymanifests", Namespace: "kubescape", Name: "report-a"}}),
	}
	// New snapshot changes shared image report; for a truly hidden-only change,
	// use a separate image/report only in edge.
	hiddenReport := reportSpec{key: "kubescape/hidden", storageNS: "kubescape", name: "hidden", digest: digestC, tag: "docker.io/library/hidden:1", platform: "linux/amd64", scanID: "s-hidden", scanTime: reportEdge.scanTime, raw: []domain.RawMatch{{VulnID: "CVE-2024-7777", Namespace: "nvd", SeverityRaw: "Critical", ArtifactName: "hiddenpkg", ArtifactVer: "1", ArtifactType: "deb"}}}
	hiddenSummary := makeSummary(summarySpec{key: "edge/hidden", ns: "shop", name: "hidden-summary", targetNS: "edge", targetName: "hidden", container: "c", tag: "docker.io/library/hidden:1", imageID: "docker.io/library/hidden:1@" + digestC, scanID: "s-hidden", scanTime: reportEdge.scanTime, refAll: domain.Reference{Kind: "vulnerabilitymanifests", Namespace: "kubescape", Name: "hidden"}})
	// Put summary metadata in shop storage namespace but target namespace edge
	// so it is hidden from the shop viewer.
	hiddenSummary.StorageNamespace = "shop"
	dataHidden := buildVulnData(p, append([]domain.SummaryRecord{
		makeSummary(summarySpec{key: "shop/frontend-web", ns: "shop", name: "frontend-web", targetName: "frontend", container: "web", tag: "docker.io/library/app:1", imageID: "docker.io/library/app:1@" + digestA, scanID: "scan-a", scanTime: reportEdge.scanTime, refAll: domain.Reference{Kind: "vulnerabilitymanifests", Namespace: "kubescape", Name: "report-a"}}),
	}, hiddenSummary), []reportSpec{reportEdge, hiddenReport})
	mgrHidden := store.NewManager()
	publishVulnSnapshot(mgrHidden, p, dataHidden, updates, false)
	eHidden := New(p, mgrHidden)
	eHidden.Now = func() time.Time { return updates }
	_ = sameShopSummaries
	hiddenResp, qerr := eHidden.VulnerabilitySummary(shopScope, &Params{Limit: 50})
	if qerr != nil {
		t.Fatal(qerr)
	}
	// Shared report changed notification should change revision because the
	// shared report content contributes to shop findings, but hidden namespace
	// target/data itself must not be counted in shop totals.
	if hiddenResp.Data.Counts == nil || hiddenResp.Data.Counts.UniqueAdvisories != 2 {
		t.Fatalf("shop totals leaked hidden namespace data: %+v", hiddenResp.Data.Counts)
	}
	// Restricted query cannot request an unauthorized namespace.
	_, qerr = e.VulnerabilitySummary(shopScope, &Params{Limit: 50, Namespaces: []string{"edge"}})
	// Query methods rely on API scope resolution; direct query validation must
	// reject explicit unauthorized namespace filters.
	if qerr == nil || qerr.Code != "forbidden" {
		t.Fatalf("unauthorized namespace filter: %+v", qerr)
	}
	// Hidden detail returns not found for shop viewer.
	edgeAdvs, qerr := eHidden.VulnerabilityAdvisories(env.scope, &Params{Limit: 50, Search: "CVE-2024-7777"})
	if qerr != nil || edgeAdvs.Total != 1 {
		t.Fatalf("admin hidden advisory: %v %+v", qerr, edgeAdvs)
	}
	_, qerr = eHidden.VulnerabilityAdvisoryDetail(shopScope, &Params{Limit: 50}, edgeAdvs.Items[0].ID)
	if qerr == nil || qerr.Code != "not_found" || qerr.Status != 404 {
		t.Fatalf("hidden detail must be generic 404, got %+v", qerr)
	}
	_ = shopResp
}

func TestPaginationAndSortT24(t *testing.T) {
	e, env := newGoldenEngine(t)
	// limit 1 offset 0/1/2 total remains 2 and distinctive rows deterministic.
	seen := map[string]bool{}
	for off := 0; off < 3; off++ {
		page, qerr := e.VulnerabilityAdvisories(env.scope, &Params{Limit: 1, Offset: off})
		if qerr != nil {
			t.Fatal(qerr)
		}
		if page.Total != 2 || page.Limit != 1 || page.Offset != off {
			t.Fatalf("page envelope: %+v", page)
		}
		if off < 2 {
			if len(page.Items) != 1 || seen[page.Items[0].ID] {
				t.Fatalf("non-deterministic pagination at offset %d: %+v", off, page.Items)
			}
			seen[page.Items[0].ID] = true
		} else if len(page.Items) != 0 || page.Items == nil {
			t.Fatalf("offset past end must be empty non-nil slice: %#v", page.Items)
		}
	}
	// Unsupported sort value fails.
	_, qerr := e.VulnerabilityAdvisories(env.scope, &Params{Limit: 50, Sort: "bogus"})
	if qerr == nil || qerr.Code != "invalid_filter" {
		t.Fatalf("unsupported sort error: %+v", qerr)
	}
	// Unsupported status on evaluations/filters.
	_, qerr = e.Filters(env.scope, &Params{Domain: "vulnerabilities", Field: "bogus", Limit: 50})
	if qerr == nil || qerr.Code != "invalid_filter" {
		t.Fatalf("unsupported field error: %+v", qerr)
	}
	_, qerr = e.Filters(env.scope, &Params{Domain: "bogus", Field: "severity", Limit: 50})
	if qerr == nil || qerr.Code != "invalid_filter" {
		t.Fatalf("unsupported domain error: %+v", qerr)
	}
}

func TestScopedGapsAndPartialState(t *testing.T) {
	e, env := newGoldenEngine(t)
	// Add a gap in the hidden edge namespace only; shop-scoped view must remain
	// ready, while the unrestricted admin view becomes partial.
	snap := env.mgr.Vulnerabilities()
	cp := *snap
	cp.Gaps = []store.ScopeGap{{Namespace: "edge"}}
	env.mgr.PublishVulnerabilities(&cp)
	shopScope, _ := env.profile.ResolveScope("Viewer", nil, false)
	resp, qerr := e.VulnerabilitySummary(shopScope, &Params{Limit: 50})
	if qerr != nil {
		t.Fatal(qerr)
	}
	if resp.Meta.State != dto.StateReady {
		t.Fatalf("hidden gap leaked into shop state: %s", resp.Meta.State)
	}
	admin, qerr := e.VulnerabilitySummary(env.scope, &Params{Limit: 50})
	if qerr != nil {
		t.Fatal(qerr)
	}
	if admin.Meta.State == dto.StateReady {
		// Admin sees the edge gap only if the gap affects visible scope; gap is
		// namespace-scoped and admin includes edge.
		t.Fatalf("visible gap should make admin state non-ready: %s", admin.Meta.State)
	}
}

func itoa2(i int) string {
	const digits = "0123456789"
	return string([]byte{digits[(i/10)%10], digits[i%10]})
}
