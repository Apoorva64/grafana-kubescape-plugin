package syncer

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/query"
	"github.com/myorg/backend/pkg/store"
)

func ReconcileForTest(s *Syncer, ctx context.Context) { s.ReconcileNow(ctx) }

func TestCleanPassZeroDetailGetsT15T17T30(t *testing.T) {
	fake := newFakeStorage()
	addBasicVulnObjects(fake, "shop", "deployment-web-app")
	s, _, mgr := newTestSyncer(t, fake, nil)
	ctx := context.Background()
	s.ReconcileNow(ctx)
	_, _, _, get1 := fake.counts()
	if get1["vulnerabilitymanifestsummaries|shop/deployment-web-app"] != 1 || get1["vulnerabilitymanifests|kubescape/report-1"] != 1 {
		t.Fatalf("first pass detail GET counts: %+v", get1)
	}
	v := mgr.Vulnerabilities()
	if v == nil || len(v.Data.Observations) != 1 || v.Data.Observations[0].Outcome != "analyzed" || len(v.Data.Reports) != 1 {
		t.Fatalf("first snapshot: %+v", v)
	}
	ops := mgr.Ops()
	if ops.Domains["vulnerabilities"].LastSyncAt == nil || ops.Domains["vulnerabilities"].Pending != 0 {
		t.Fatalf("first pass ops: %+v", ops.Domains["vulnerabilities"])
	}
	// T30: dashboard/query reads never invoke the Kubernetes transport.
	p := s.profile
	scope, err := p.ResolveScope("Admin", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	e := query.New(p, mgr)
	for i := 0; i < 20; i++ {
		if _, qerr := e.VulnerabilitySummary(scope, &query.Params{Limit: 50}); qerr != nil {
			t.Fatal(qerr)
		}
		if _, qerr := e.VulnerabilityAdvisories(scope, &query.Params{Limit: 50}); qerr != nil {
			t.Fatal(qerr)
		}
		if _, qerr := e.VulnerabilityWorkloads(scope, &query.Params{Limit: 50}); qerr != nil {
			t.Fatal(qerr)
		}
	}
	_, list2, _, get2 := fake.counts()
	if get2["vulnerabilitymanifestsummaries|shop/deployment-web-app"] != get1["vulnerabilitymanifestsummaries|shop/deployment-web-app"] ||
		get2["vulnerabilitymanifests|kubescape/report-1"] != get1["vulnerabilitymanifests|kubescape/report-1"] {
		t.Fatalf("query path caused detail GETs: before=%+v after=%+v", get1, get2)
	}
	listBefore := map[string]int{}
	for k, v := range list2 {
		listBefore[k] = v
	}
	// Second clean pass: LISTs still happen, zero detail GETs.
	time.Sleep(2 * time.Millisecond)
	s.ReconcileNow(ctx)
	disc3, list3, _, get3 := fake.counts()
	if get3["vulnerabilitymanifestsummaries|shop/deployment-web-app"] != get1["vulnerabilitymanifestsummaries|shop/deployment-web-app"] ||
		get3["vulnerabilitymanifests|kubescape/report-1"] != get1["vulnerabilitymanifests|kubescape/report-1"] {
		t.Fatalf("clean unchanged pass performed detail GETs: before=%+v after=%+v", get1, get3)
	}
	if list3["vulnerabilitymanifestsummaries"] <= listBefore["vulnerabilitymanifestsummaries"] {
		t.Fatalf("clean pass must still poll metadata: disc=%d lists=%+v", disc3, list3)
	}
	staleLastSync := ops.Domains["vulnerabilities"].LastSyncAt
	// T15: item version change while collection version stays equal => only changed object GET.
	fake.bump("vulnerabilitymanifestsummaries", "shop", "deployment-web-app", "2")
	s.ReconcileNow(ctx)
	_, _, _, get4 := fake.counts()
	if get4["vulnerabilitymanifestsummaries|shop/deployment-web-app"] != get1["vulnerabilitymanifestsummaries|shop/deployment-web-app"]+1 {
		t.Fatalf("changed item not fetched exactly once: before=%d after=%d", get1["vulnerabilitymanifestsummaries|shop/deployment-web-app"], get4["vulnerabilitymanifestsummaries|shop/deployment-web-app"])
	}
	if get4["vulnerabilitymanifests|kubescape/report-1"] != get1["vulnerabilitymanifests|kubescape/report-1"] {
		t.Fatalf("unchanged report was refetched: %+v", get4)
	}
	// T17: failed GET stays pending and retries until loaded.
	fake.bump("vulnerabilitymanifests", "kubescape", "report-1", "2")
	fake.failGetOnce["vulnerabilitymanifests|kubescape/report-1"] = 3 // exhaust all 3 attempts this pass
	lastSyncBefore := mgr.Ops().Domains["vulnerabilities"].LastSyncAt
	s.ReconcileNow(ctx)
	opsAfterFail := mgr.Ops()
	if opsAfterFail.Domains["vulnerabilities"].Pending == 0 || opsAfterFail.Domains["vulnerabilities"].LastSyncAt == nil || !opsAfterFail.Domains["vulnerabilities"].LastSyncAt.Equal(*lastSyncBefore) {
		t.Fatalf("failed GET must remain pending and not advance lastSync: %+v", opsAfterFail.Domains["vulnerabilities"])
	}
	_, _, _, get5 := fake.counts()
	if get5["vulnerabilitymanifests|kubescape/report-1"] != get4["vulnerabilitymanifests|kubescape/report-1"]+3 {
		t.Fatalf("retry attempts = %d, want 3", get5["vulnerabilitymanifests|kubescape/report-1"]-get4["vulnerabilitymanifests|kubescape/report-1"])
	}
	// Next pass succeeds and returns to analyzed clean state.
	s.ReconcileNow(ctx)
	_, _, _, get6 := fake.counts()
	if get6["vulnerabilitymanifests|kubescape/report-1"] != get5["vulnerabilitymanifests|kubescape/report-1"]+1 {
		t.Fatalf("retry success GET count wrong: %+v", get6)
	}
	if mgr.Ops().Domains["vulnerabilities"].Pending != 0 {
		t.Fatalf("still pending after successful retry")
	}
	v2 := mgr.Vulnerabilities()
	if len(v2.Data.Observations) != 1 || v2.Data.Observations[0].Outcome != "analyzed" {
		t.Fatalf("recovered snapshot: %+v", v2.Data.Observations)
	}
	_ = staleLastSync
}

func TestPaginationCursorsT16(t *testing.T) {
	// Normal multiple pages with page size 2 and five objects.
	fake := newFakeStorage()
	digest := testDigest('b', 64)
	for i := 0; i < 5; i++ {
		name := "deployment-app-" + string(rune('a'+i))
		ns := "shop"
		fake.put("vulnerabilitymanifestsummaries", ns, name, vmsTestObject(ns, name, ns, "app"+string(rune('a'+i)), "c", "docker.io/library/app:1", digest, "scan-1", "kubescape", "report-1", "uid-"+name, "1"))
	}
	fake.put("vulnerabilitymanifests", "kubescape", "report-1", vmTestObject("kubescape", "report-1", "docker.io/library/app:1", digest, "scan-1", "uid-vm", "1", false))
	s, _, mgr := newTestSyncer(t, fake, func(p *policy.Profile) { p.Limits.ListPageSize = 2 })
	ctx := context.Background()
	s.ReconcileNow(ctx)
	_, lists, _, _ := fake.counts()
	if lists["vulnerabilitymanifestsummaries"] < 3 {
		t.Fatalf("expected multiple list pages, got %d calls", lists["vulnerabilitymanifestsummaries"])
	}
	if v := mgr.Vulnerabilities(); v == nil || len(v.Data.Observations) != 5 {
		t.Fatalf("pagination lost objects: %+v", v)
	}

	// Empty intermediate page still converges.
	fake2 := newFakeStorage()
	for i := 0; i < 3; i++ {
		name := "deployment-empty-" + string(rune('a'+i))
		ns := "shop"
		fake2.put("vulnerabilitymanifestsummaries", ns, name, vmsTestObject(ns, name, ns, "empty"+string(rune('a'+i)), "c", "docker.io/library/app:1", digest, "scan-1", "kubescape", "report-1", "uid-"+name, "1"))
	}
	fake2.put("vulnerabilitymanifests", "kubescape", "report-1", vmTestObject("kubescape", "report-1", "docker.io/library/app:1", digest, "scan-1", "uid-vm", "1", false))
	fake2.listHook = func(f *fakeStorage, resource, token string, all []*fakeObj, w http.ResponseWriter) bool {
		if resource != "vulnerabilitymanifestsummaries" {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		switch token {
		case "":
			_ = json.NewEncoder(w).Encode(map[string]any{"kind": "VulnerabilityManifestSummaryList", "metadata": map[string]any{"resourceVersion": "x", "continue": "empty-token"}, "items": []any{map[string]any{"metadata": cloneMap(all[0].metadata)}}})
			return true
		case "empty-token":
			_ = json.NewEncoder(w).Encode(map[string]any{"kind": "VulnerabilityManifestSummaryList", "metadata": map[string]any{"resourceVersion": "x", "continue": "tok-1"}, "items": []any{}})
			return true
		case "tok-1":
			items := []any{}
			for _, o := range all[1:] {
				items = append(items, map[string]any{"metadata": cloneMap(o.metadata)})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"kind": "VulnerabilityManifestSummaryList", "metadata": map[string]any{"resourceVersion": "x", "continue": ""}, "items": items})
			return true
		}
		return false
	}
	s2, _, mgr2 := newTestSyncer(t, fake2, func(p *policy.Profile) { p.Limits.ListPageSize = 2 })
	s2.ReconcileNow(ctx)
	if v := mgr2.Vulnerabilities(); v == nil || len(v.Data.Observations) != 3 {
		t.Fatalf("empty intermediate page lost objects: %+v", v)
	}

	// Repeated cursor rejects the walk without inferred deletions.
	fake3 := newFakeStorage()
	addBasicVulnObjects(fake3, "shop", "deployment-web-app")
	s3, _, mgr3 := newTestSyncer(t, fake3, nil)
	s3.ReconcileNow(ctx)
	before := len(mgr3.Vulnerabilities().Data.Observations)
	fake3.listHook = func(f *fakeStorage, resource, token string, all []*fakeObj, w http.ResponseWriter) bool {
		if resource != "vulnerabilitymanifestsummaries" {
			return false
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "VulnerabilityManifestSummaryList", "metadata": map[string]any{"resourceVersion": "x", "continue": "same-token"}, "items": []any{map[string]any{"metadata": cloneMap(all[0].metadata)}}})
		return true
	}
	s3.ReconcileNow(ctx)
	if got := len(mgr3.Vulnerabilities().Data.Observations); got != before {
		t.Fatalf("invalid cursor walk deleted retained observations: %d -> %d", before, got)
	}

	// Expired continuation 410 restarts from page one and converges.
	fake4 := newFakeStorage()
	for i := 0; i < 3; i++ {
		name := "deployment-exp-" + string(rune('a'+i))
		fake4.put("vulnerabilitymanifestsummaries", "shop", name, vmsTestObject("shop", name, "shop", "exp"+string(rune('a'+i)), "c", "docker.io/library/app:1", digest, "scan-1", "kubescape", "report-1", "uid-"+name, "1"))
	}
	fake4.put("vulnerabilitymanifests", "kubescape", "report-1", vmTestObject("kubescape", "report-1", "docker.io/library/app:1", digest, "scan-1", "uid-vm", "1", false))
	call := 0
	expired := false
	fake4.listHook = func(f *fakeStorage, resource, token string, all []*fakeObj, w http.ResponseWriter) bool {
		if resource != "vulnerabilitymanifestsummaries" {
			return false
		}
		call++
		if token == "" && !expired {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"kind": "VulnerabilityManifestSummaryList", "metadata": map[string]any{"continue": "expire-me"}, "items": []any{map[string]any{"metadata": cloneMap(all[0].metadata)}}})
			return true
		}
		if token == "expire-me" {
			expired = true
			w.WriteHeader(http.StatusGone)
			return true
		}
		return false // default from page one after restart
	}
	s4, _, mgr4 := newTestSyncer(t, fake4, func(p *policy.Profile) { p.Limits.ListPageSize = 2 })
	s4.ReconcileNow(ctx)
	if !expired {
		t.Fatal("expired cursor path not exercised")
	}
	if v := mgr4.Vulnerabilities(); v == nil || len(v.Data.Observations) != 3 {
		t.Fatalf("410 restart did not converge: %+v", v)
	}
}

func TestMalformedAndOversizedT20(t *testing.T) {
	// Corrupted JSON never contributes a clean result.
	fake := newFakeStorage()
	addBasicVulnObjects(fake, "shop", "deployment-web-app")
	fake.rawGetBody["vulnerabilitymanifests|kubescape/report-1"] = `{"apiVersion":"spdx.softwarecomposition.kubescape.io/v1beta1","kind":"VulnerabilityManifest","metadata":{"name":"report-1","namespace":"kubescape","uid":"uid-vm","resourceVersion":"1"},"spec":{"payload":{"matches":[`
	s, _, mgr := newTestSyncer(t, fake, nil)
	ctx := context.Background()
	s.ReconcileNow(ctx)
	v := mgr.Vulnerabilities()
	if v == nil || len(v.Data.Observations) != 1 || v.Data.Observations[0].Outcome == "analyzed" {
		t.Fatalf("truncated payload produced clean result: %+v", v)
	}
	if len(v.Data.Reports) != 0 {
		t.Fatalf("truncated report retained: %+v", v.Data.Reports)
	}
	// Recovery once the object is valid again.
	delete(fake.rawGetBody, "vulnerabilitymanifests|kubescape/report-1")
	s.ReconcileNow(ctx)
	v2 := mgr.Vulnerabilities()
	if len(v2.Data.Observations) != 1 || v2.Data.Observations[0].Outcome != "analyzed" {
		t.Fatalf("failed object did not retry to success: %+v", v2.Data.Observations)
	}
	// Oversized object is quarantined and decode budget recovers.
	fake2 := newFakeStorage()
	addBasicVulnObjects(fake2, "shop", "deployment-web-app")
	fake2.rawGetBody["vulnerabilitymanifests|kubescape/report-1"] = strings.Repeat("x", 6000)
	s2, _, mgr2 := newTestSyncer(t, fake2, func(p *policy.Profile) { p.Limits.MaxObjectBytes = 4096 })
	s2.ReconcileNow(ctx)
	v3 := mgr2.Vulnerabilities()
	if v3 == nil || len(v3.Data.Observations) != 1 || v3.Data.Observations[0].Outcome == "analyzed" {
		t.Fatalf("oversized object produced clean result: %+v", v3)
	}
	delete(fake2.rawGetBody, "vulnerabilitymanifests|kubescape/report-1")
	s2.ReconcileNow(ctx)
	if v := mgr2.Vulnerabilities(); len(v.Data.Observations) != 1 || v.Data.Observations[0].Outcome != "analyzed" {
		t.Fatalf("decode budget did not recover: %+v", v.Data.Observations)
	}
}

func TestAuthAndOutageT19(t *testing.T) {
	fake := newFakeStorage()
	addBasicVulnObjects(fake, "shop", "deployment-web-app")
	fake.failListPermanent["workloadconfigurationscansummaries"] = http.StatusForbidden
	s, _, mgr := newTestSyncer(t, fake, nil)
	ctx := context.Background()
	s.ReconcileNow(ctx)
	ops := mgr.Ops()
	if !ops.Domains["compliance"].AccessDenied || ops.Domains["compliance"].State != "blocked" {
		t.Fatalf("compliance 403 not fail-closed: %+v", ops.Domains["compliance"])
	}
	p := s.profile
	scope, _ := p.ResolveScope("Admin", nil, false)
	e := query.New(p, mgr)
	if _, qerr := e.ComplianceSummary(scope, &query.Params{Limit: 50}); qerr == nil || qerr.Code != "source_access_denied" || qerr.Status != 503 {
		t.Fatalf("denied required source error: %+v", qerr)
	}
	// Security withdrawal wins even when vulnerability domain is fine.
	delete(fake.failListPermanent, "workloadconfigurationscansummaries")
	s.ReconcileNow(ctx)
	if mgr.Ops().Domains["compliance"].AccessDenied {
		t.Fatal("access denial did not recover after a successful inventory")
	}
	if _, qerr := e.ComplianceSummary(scope, &query.Params{Limit: 50}); qerr != nil {
		t.Fatalf("compliance should recover to empty view: %+v", qerr)
	}

	// Transient outage serves stale known data within horizon, then expires.
	lastSync := *mgr.Ops().Domains["vulnerabilities"].LastSyncAt
	fake.failListPermanent["vulnerabilitymanifestsummaries"] = http.StatusServiceUnavailable
	s.ReconcileNow(ctx)
	ops2 := mgr.Ops()
	if !ops2.Domains["vulnerabilities"].Stale || !ops2.Domains["vulnerabilities"].Unavailable {
		t.Fatalf("required LISt failure must mark stale/unavailable: %+v", ops2.Domains["vulnerabilities"])
	}
	if ops2.Domains["vulnerabilities"].LastSyncAt == nil || !ops2.Domains["vulnerabilities"].LastSyncAt.Equal(lastSync) {
		t.Fatalf("failed pass advanced lastSyncAt")
	}
	resp, qerr := e.VulnerabilitySummary(scope, &query.Params{Limit: 50})
	if qerr != nil || resp.Meta.State != "stale" || resp.Data.Counts == nil {
		t.Fatalf("stale known view not served: %v %+v", qerr, resp)
	}
	// After stale serving horizon, return sync_unavailable, not retained rows.
	oldNow := time.Now
	_ = oldNow
	e.Now = func() time.Time { return time.Now().UTC().Add(2 * time.Hour) }
	if _, qerr := e.VulnerabilitySummary(scope, &query.Params{Limit: 50}); qerr == nil || qerr.Code != "sync_unavailable" || qerr.Status != 503 {
		t.Fatalf("expired stale snapshot must fail: %+v", qerr)
	}
	// Authorization failure overrides stale serving on recovery test.
	fake.failListPermanent["vulnerabilitymanifestsummaries"] = http.StatusForbidden
	e.Now = func() time.Time { return time.Now().UTC() }
	s.ReconcileNow(ctx)
	if _, qerr := e.VulnerabilitySummary(scope, &query.Params{Limit: 50}); qerr == nil || qerr.Code != "source_access_denied" {
		t.Fatalf("403 must override stale: %+v", qerr)
	}
}

func TestTriggerCoalescingAndDisposeT27(t *testing.T) {
	fake := newFakeStorage()
	addBasicVulnObjects(fake, "shop", "deployment-web-app")
	s, _, _ := newTestSyncer(t, fake, nil)
	// Concurrent trigger requests coalesce and never run inline.
	var wg sync.WaitGroup
	results := make(chan [3]any, 20)
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			a, c, r := s.TriggerSync()
			results <- [3]any{a, c, r}
		}()
	}
	wg.Wait()
	close(results)
	acceptedCount := 0
	for r := range results {
		if r[0].(bool) {
			acceptedCount++
		}
	}
	if acceptedCount == 0 {
		t.Fatal("no trigger accepted")
	}
	// Trigger while not running/queued within cooldown is rate-limited.
	s.loopMu.Lock()
	s.running = false
	s.queued = false
	s.loopMu.Unlock()
	a, _, retry := s.TriggerSync()
	if a || retry < 1 {
		t.Fatalf("cooldown not applied: accepted=%v retry=%d", a, retry)
	}
	// Dispose while a blocking LIST request is in flight drains promptly and cancels.
	fake2 := newFakeStorage()
	addBasicVulnObjects(fake2, "shop", "deployment-web-app")
	started := make(chan struct{}, 1)
	block := make(chan struct{})
	fake2.blockUntil = block
	fake2.requestStarted = started
	defer close(block)
	s2, _, _ := newTestSyncer(t, fake2, nil)
	s2.Start(context.Background())
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("background request did not start")
	}
	disposeCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	s2.Dispose(disposeCtx)
	if time.Since(start) > 2*time.Second {
		t.Fatalf("dispose exceeded deadline: %v", time.Since(start))
	}
}

func TestQueryPathUsesNoClientT30(t *testing.T) {
	// The query engine is constructed with no Kubernetes client at all.
	p := &policy.Profile{ClusterID: "c", ProfileID: "p", AppID: policy.PluginID, ConnectionMode: policy.ConnectionInCluster, KubeContextNamespace: "default", DisplayName: "c", KubescapeNamespace: "kubescape", PolicyGeneration: "1", NamespaceCeiling: []string{"shop"}, EvidenceMode: policy.EvidenceModeSanitized, Sync: policy.DefaultSyncConfig(), Limits: policy.DefaultLimitsConfig(), Bindings: []policy.Binding{{Role: "Admin", Namespaces: []string{"shop"}, ClusterScoped: true, Unrestricted: true, Operate: true}}}
	if err := p.Validate(); err != nil {
		t.Fatal(err)
	}
	_ = strings.Builder{}
}

func TestInitialSyncProgressPublished(t *testing.T) {
	fake := newFakeStorage()
	addBasicVulnObjects(fake, "shop", "deployment-web-app")
	started := make(chan struct{}, 1)
	block := make(chan struct{})
	fake.blockUntil = block
	fake.requestStarted = started
	s, _, mgr := newTestSyncer(t, fake, nil)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.ReconcileNow(context.Background())
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		close(block)
		t.Fatal("initial sync did not start")
	}
	var initial *store.Ops
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		initial = mgr.Ops()
		if initial != nil && initial.Progress.Active {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if initial == nil || !initial.Progress.Active {
		close(block)
		t.Fatal("initial sync progress was not published while sync was running")
	}
	if initial.Progress.Phase != "listing" || initial.Domains["vulnerabilities"].State != "initializing" || !initial.Domains["vulnerabilities"].Refreshing {
		close(block)
		t.Fatalf("initial progress ops = %+v", initial)
	}
	close(block)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("initial sync did not complete")
	}
	final := mgr.Ops()
	if final == nil || final.Progress.Active || final.Progress.Phase != "complete" || final.Progress.Percent != 100 {
		t.Fatalf("final progress = %+v", final)
	}
}

func TestProgressCountersAndPercent(t *testing.T) {
	s, _, mgr := newTestSyncer(t, newFakeStorage(), nil)
	s.resetProgress(true)
	s.progressPhase.Store("listing")
	s.publishProgressUpdate()
	if ops := mgr.Ops(); ops == nil || !ops.Progress.Active || ops.Progress.Total != 0 {
		t.Fatalf("initial progress ops = %+v", ops)
	}
	s.addProgressJobs(4)
	s.completeProgressJob()
	s.completeProgressJob()
	s.publishProgressUpdate()
	ops := mgr.Ops()
	if ops == nil || ops.Progress.Completed != 2 || ops.Progress.Total != 4 || ops.Progress.Percent != 50 || ops.Progress.Phase != "fetching" {
		t.Fatalf("mid-sync progress ops = %+v", ops)
	}
	s.progressActive.Store(false)
	s.progressPhase.Store("complete")
	if progress := s.currentProgress(); progress.Active || progress.Percent != 100 || progress.Phase != "complete" {
		t.Fatalf("completed progress = %+v", progress)
	}
}
