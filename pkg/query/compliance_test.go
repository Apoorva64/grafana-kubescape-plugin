package query

import (
	"testing"
	"time"

	"github.com/myorg/backend/pkg/api/dto"
	"github.com/myorg/backend/pkg/catalog"
	"github.com/myorg/backend/pkg/domain"
	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/store"
)

func testCatalogView(ids ...string) domain.CatalogView {
	v := domain.CatalogView{
		Revision: "test-rev", Controls: map[string]domain.ControlDefinition{},
		AllControls: append([]string(nil), ids...),
	}
	controls := map[string]string{}
	ctlList := make([]domain.ControlDefinition, 0, len(ids))
	for _, id := range ids {
		name := "Control " + id
		controls[id] = name
		v.Controls[id] = domain.ControlDefinition{
			ID: id, Name: name, Description: "Description for " + id,
			Remediation: "Reviewed remediation for " + id, References: []string{"https://kubernetes.io/docs/"},
			FrameworkIDs: []string{"framework-a"},
		}
		ctlList = append(ctlList, v.Controls[id])
	}
	v.Frameworks = []domain.FrameworkDefinition{{
		ID: "framework-a", Name: "Framework A", Controls: append([]string(nil), ids...), ControlNames: controls,
	}}
	return v
}

func compSummary(key, ns, kind, group, version, name, ctrlID, status, severity string, scan time.Time) domain.ComplianceSummaryRecord {
	return domain.ComplianceSummaryRecord{
		Key: key, UID: "uid-" + key, RV: "1", StorageNamespace: ns, Name: key,
		TargetKind: kind, TargetAPIGroup: group, TargetAPIVersion: version,
		TargetNamespace: ns, TargetName: name, ScanTime: &scan, SpecValid: true,
		Controls: []domain.RawControlEvaluation{{ControlID: ctrlID, Severity: severity, Status: status}},
	}
}

func buildComplianceData(p *policy.Profile, summaries []domain.ComplianceSummaryRecord, scans []domain.EvidenceScanRecord, cat domain.CatalogView, disabled, forbidden bool) domain.ComplianceData {
	return domain.BuildComplianceSnapshot(domain.ComplianceInput{
		ClusterID: p.ClusterID, Summaries: summaries, EvidenceScans: scans,
		EvidenceDisabled: disabled, EvidenceForbidden: forbidden, Catalog: cat,
	})
}

func TestComplianceWorkedExampleT10(t *testing.T) {
	p := adminProfile(t, "shop")
	scan := time.Date(2026, 12, 22, 11, 45, 0, 0, time.UTC)
	cat := testCatalogView("C-0001", "C-0002", "C-0003", "C-0004", "C-0005", "C-0006")
	var summaries []domain.ComplianceSummaryRecord
	for i := 0; i < 100; i++ {
		ns := "shop"
		name := "res-" + itoa3(i)
		key := ns + "/" + name
		controls := []domain.RawControlEvaluation{
			{ControlID: "C-0001", Severity: "High", Status: statusFor(i < 1)},
			{ControlID: "C-0002", Severity: "High", Status: statusFor(i < 2)},
			{ControlID: "C-0003", Severity: "High", Status: statusFor(i < 3)},
			{ControlID: "C-0004", Severity: "High", Status: "passed"},
		}
		if i < 30 {
			controls = append(controls, domain.RawControlEvaluation{ControlID: "C-0005", Severity: "Low", Status: "skipped"})
		}
		summaries = append(summaries, domain.ComplianceSummaryRecord{
			Key: key, UID: "uid-" + key, RV: "1", StorageNamespace: ns, Name: name,
			TargetKind: "ConfigMap", TargetAPIGroup: "", TargetAPIVersion: "v1",
			TargetNamespace: ns, TargetName: name, ScanTime: &scan, SpecValid: true, Controls: controls,
		})
	}
	data := buildComplianceData(p, summaries, nil, cat, true, false)
	mgr := store.NewManager()
	publishComplianceSnapshot(mgr, p, data, fixedNow(), false)
	e := New(p, mgr)
	e.Now = fixedNow
	scope, _ := p.ResolveScope("Admin", nil, false)
	resp, qerr := e.ComplianceSummary(scope, &Params{Limit: 50, Framework: "framework-a"})
	if qerr != nil {
		t.Fatal(qerr)
	}
	score := resp.Data.Score
	if score == nil || score.ObservedScore == nil || *score.ObservedScore != 98.5 {
		t.Fatalf("observed score: %+v", score)
	}
	if score.FullyPassedPercent == nil || *score.FullyPassedPercent != 25 {
		t.Fatalf("fully passed: %+v", score)
	}
	if score.ScoreSource != "catalog-reconstructed" || score.UpstreamComplianceScore != nil {
		t.Fatalf("score source/upstream: %+v", score)
	}
	if score.CatalogControls == nil || *score.CatalogControls != 6 || score.ObservedControls != 5 || score.EvaluatedControls != 4 ||
		score.SkippedOnlyControls != 1 || score.NoDataControls != 1 || score.UnscoredControls != 2 ||
		score.FailedEvaluations != 6 || score.FailedControls != 3 || score.FullyPassedControls != 1 || score.FailedResources != 3 {
		t.Fatalf("score counters: %+v", *score)
	}
	if score.ControlCoveragePercent == nil || *score.ControlCoveragePercent != 66.67 {
		t.Fatalf("coverage percent: %+v", score.ControlCoveragePercent)
	}
	if resp.Data.Evidence.Disabled != 6 || resp.Data.Evidence.Ready != 0 {
		t.Fatalf("evidence counts: %+v", resp.Data.Evidence)
	}
	if resp.Data.FailedBySeverity == nil || resp.Data.FailedBySeverity.High != 6 {
		t.Fatalf("failedBySeverity: %+v", resp.Data.FailedBySeverity)
	}
	// Controls population includes all six catalog controls, including absent.
	controls, qerr := e.ComplianceControls(scope, &Params{Limit: 50, Framework: "framework-a"})
	if qerr != nil || controls.Total != 6 {
		t.Fatalf("controls: %v total=%d", qerr, controls.Total)
	}
	byID := map[string]dto.Control{}
	for _, c := range controls.Items {
		byID[c.ID] = c
	}
	if byID["C-0004"].ObservedScore == nil || *byID["C-0004"].ObservedScore != 100 || byID["C-0004"].Status != "passed" {
		t.Fatalf("C-0004 row: %+v", byID["C-0004"])
	}
	if byID["C-0005"].Status != "skipped" || byID["C-0005"].ObservedScore != nil {
		t.Fatalf("C-0005 row: %+v", byID["C-0005"])
	}
	if byID["C-0006"].Status != "no_data" || byID["C-0006"].Resources.Total != 0 {
		t.Fatalf("C-0006 row: %+v", byID["C-0006"])
	}
	if byID["C-0001"].Status != "failed" || byID["C-0001"].ObservedScore == nil || *byID["C-0001"].ObservedScore != 99 {
		t.Fatalf("C-0001 row: %+v", byID["C-0001"])
	}
	// All observed independent selection.
	all, qerr := e.ComplianceSummary(scope, &Params{Limit: 50})
	if qerr != nil {
		t.Fatal(qerr)
	}
	if all.Data.Score.ScoreSource != "observed-controls" || all.Data.Score.CatalogControls != nil || all.Data.Score.ObservedControls != 5 || all.Data.Score.EvaluatedControls != 4 || all.Data.Score.SkippedOnlyControls != 1 || all.Data.Score.NoDataControls != 0 {
		t.Fatalf("all observed score: %+v", *all.Data.Score)
	}
	// Framework cards.
	frameworks, qerr := e.ComplianceFrameworks(scope, &Params{Limit: 50})
	if qerr != nil || frameworks.Total != 1 {
		t.Fatalf("frameworks: %v %+v", qerr, frameworks)
	}
	if frameworks.Items[0].Score.ObservedScore == nil || *frameworks.Items[0].Score.ObservedScore != 98.5 || frameworks.Items[0].Score.CatalogControls == nil || *frameworks.Items[0].Score.CatalogControls != 6 {
		t.Fatalf("framework card: %+v", frameworks.Items[0])
	}
	// Table filters must not change score. Filter status=failed yields controls rows only.
	failed, qerr := e.ComplianceControls(scope, &Params{Limit: 50, Framework: "framework-a", Status: "failed"})
	if qerr != nil || failed.Total != 3 {
		t.Fatalf("filtered controls: %v total=%d", qerr, failed.Total)
	}
	for _, row := range failed.Items {
		if row.Status != "failed" {
			t.Fatalf("nonfailed row returned: %+v", row)
		}
	}
}

func itoa3(i int) string {
	const digits = "0123456789"
	return string([]byte{digits[(i/100)%10], digits[(i/10)%10], digits[i%10]})
}

func statusFor(failed bool) string {
	if failed {
		return "failed"
	}
	return "passed"
}

func TestPinnedCatalogT12(t *testing.T) {
	p := adminProfile(t, "shop")
	scan := time.Date(2026, 12, 22, 11, 45, 0, 0, time.UTC)
	cat, err := catalog.Load()
	if err != nil {
		t.Fatal(err)
	}
	view := domain.CatalogView{Revision: cat.Revision, Controls: map[string]domain.ControlDefinition{}, AllControls: cat.AllControlIDs()}
	for _, f := range cat.Frameworks {
		names := map[string]string{}
		for k, v := range f.ControlNames {
			names[k] = v
		}
		view.Frameworks = append(view.Frameworks, domain.FrameworkDefinition{ID: f.ID, Name: f.Name, Controls: append([]string(nil), f.Controls...), ControlNames: names})
	}
	for id, ctl := range cat.Controls {
		view.Controls[id] = domain.ControlDefinition{ID: id, Name: ctl.Name, Description: ctl.Description, Remediation: ctl.Remediation, References: append([]string(nil), ctl.References...), FrameworkIDs: cat.FrameworkIDsForControl(id)}
	}
	if len(cat.AllControlIDs()) != 295 || len(cat.Controls) != 295 {
		t.Fatalf("catalog union size = %d/%d, want 295", len(cat.AllControlIDs()), len(cat.Controls))
	}
	all, _ := cat.ByID("allcontrols")
	if len(all.Controls) != 294 {
		t.Fatalf("allcontrols size = %d, want 294", len(all.Controls))
	}
	for _, cid := range all.Controls {
		if cid == "C-0327" {
			t.Fatal("C-0327 must not be in allcontrols at this revision")
		}
	}
	arh, _ := cat.ByID("agent-runtime-hardening")
	found := false
	for _, cid := range arh.Controls {
		if cid == "C-0327" {
			found = true
		}
	}
	if !found {
		t.Fatal("C-0327 must belong to agent-runtime-hardening")
	}
	ids := cat.FrameworkIDsForControl("C-0327")
	if len(ids) != 1 || ids[0] != "agent-runtime-hardening" {
		t.Fatalf("C-0327 frameworks = %v", ids)
	}
	sum := domain.ComplianceSummaryRecord{
		Key: "shop/x", UID: "uid-x", RV: "1", StorageNamespace: "shop", Name: "x",
		TargetKind: "ConfigMap", TargetAPIVersion: "v1", TargetNamespace: "shop", TargetName: "x",
		ScanTime: &scan, SpecValid: true,
		Controls: []domain.RawControlEvaluation{
			{ControlID: "C-0327", Severity: "High", Status: "passed"},
			{ControlID: "C-SYNTH-1", Severity: "Low", Status: "failed"},
		},
	}
	data := buildComplianceData(p, []domain.ComplianceSummaryRecord{sum}, nil, view, true, false)
	mgr := store.NewManager()
	publishComplianceSnapshot(mgr, p, data, fixedNow(), false)
	e := New(p, mgr)
	e.Now = fixedNow
	scope, _ := p.ResolveScope("Admin", nil, false)
	resp, qerr := e.ComplianceSummary(scope, &Params{Limit: 50})
	if qerr != nil || resp.Data.UnmappedControlCount != 1 {
		t.Fatalf("unmapped summary: %v %+v", qerr, resp)
	}
	allControls, qerr := e.ComplianceControls(scope, &Params{Limit: 50})
	if qerr != nil {
		t.Fatal(qerr)
	}
	if allControls.Total != 2 {
		t.Fatalf("all observed controls total = %d", allControls.Total)
	}
	detail, qerr := e.ComplianceControlDetail(scope, &Params{Limit: 50}, "C-SYNTH-1")
	if qerr != nil || detail.Data.NameSource != "identifier" || detail.Data.RemediationSummary != nil {
		t.Fatalf("synthetic control detail: %v %+v", qerr, detail)
	}
	// AllControls framework excludes C-0327; AgentRuntimeHardening includes it.
	allCards, qerr := e.ComplianceFrameworks(scope, &Params{Limit: 50})
	if qerr != nil {
		t.Fatal(qerr)
	}
	for _, f := range allCards.Items {
		if f.ID == "allcontrols" && (f.Score.CatalogControls == nil || *f.Score.CatalogControls != 294) {
			t.Fatalf("allcontrols card score: %+v", f.Score)
		}
		if f.ID == "agent-runtime-hardening" && (f.Score.CatalogControls == nil || *f.Score.CatalogControls != 10) {
			t.Fatalf("arh card score: %+v", f.Score)
		}
	}
	allCtl, qerr := e.ComplianceControls(scope, &Params{Limit: 50, Framework: "allcontrols"})
	if qerr != nil {
		t.Fatal(qerr)
	}
	for _, c := range allCtl.Items {
		if c.ID == "C-0327" {
			t.Fatal("C-0327 must not appear in allcontrols membership")
		}
	}
	arhCtl, qerr := e.ComplianceControls(scope, &Params{Limit: 50, Framework: "agent-runtime-hardening"})
	if qerr != nil {
		t.Fatal(qerr)
	}
	found = false
	for _, c := range arhCtl.Items {
		if c.ID == "C-0327" {
			found = true
		}
	}
	if !found {
		t.Fatal("C-0327 missing from AgentRuntimeHardening controls")
	}
}

func TestComplianceEvidenceT13T14(t *testing.T) {
	p := adminProfile(t, "shop")
	scan := time.Date(2026, 12, 22, 11, 45, 0, 0, time.UTC)
	cat := testCatalogView("C-0001", "C-0002", "C-0003")
	sum := domain.ComplianceSummaryRecord{
		Key: "shop/web", UID: "uid-web", RV: "1", StorageNamespace: "shop", Name: "web",
		TargetKind: "Deployment", TargetAPIGroup: "apps", TargetAPIVersion: "v1",
		TargetNamespace: "shop", TargetName: "web", ScanTime: &scan, SpecValid: true,
		Controls: []domain.RawControlEvaluation{
			{ControlID: "C-0001", Severity: "Critical", Status: "failed"},
			{ControlID: "C-0002", Severity: "High", Status: "failed"},
			{ControlID: "C-0003", Severity: "Medium", Status: "failed"},
		},
	}
	makeScan := func(t time.Time) domain.EvidenceScanRecord {
		paths := []domain.RawPathEvidence{{FailedPath: "spec.template.spec.containers[0].securityContext.privileged", FixPath: "spec.template.spec.containers[0].securityContext.privileged", FixValue: "SECRET_VALUE", FixCommand: "rm -rf /"}}
		paths2 := append([]domain.RawPathEvidence{{FailedPath: "spec.template.spec.containers[0].image", FixPath: "spec.template.spec.containers[0].image"}}, paths...)
		return domain.EvidenceScanRecord{
			Key: "shop/deployment-web", UID: "uid-wcs", RV: "1", StorageNamespace: "shop", Name: "deployment-web",
			TargetKind: "Deployment", TargetAPIGroup: "apps", TargetAPIVersion: "v1",
			TargetNamespace: "shop", TargetName: "web", ScanTime: &t, SpecValid: true,
			Controls: []domain.RawControlEvidence{
				{ControlID: "C-0001", Rules: []domain.RawRuleEvidence{{RuleName: "rule-a", Paths: paths2}, {RuleName: "rule-b", Paths: paths}}},
				{ControlID: "C-0002", Rules: []domain.RawRuleEvidence{{RuleName: "rule-c", Paths: paths}}},
				{ControlID: "C-0003", Rules: []domain.RawRuleEvidence{{RuleName: "rule-d", Paths: paths}}},
			},
		}
	}
	// T13: one resource, three failed controls, many paths.
	data := buildComplianceData(p, []domain.ComplianceSummaryRecord{sum}, []domain.EvidenceScanRecord{makeScan(scan)}, cat, false, false)
	mgr := store.NewManager()
	publishComplianceSnapshot(mgr, p, data, fixedNow(), false)
	e := New(p, mgr)
	e.Now = fixedNow
	scope, _ := p.ResolveScope("Admin", nil, false)
	resources, qerr := e.ComplianceResources(scope, &Params{Limit: 50})
	if qerr != nil || resources.Total != 1 {
		t.Fatalf("resources: %v %+v", qerr, resources)
	}
	r := resources.Items[0]
	if r.Status != "failed" || r.Controls.Failed != 3 || r.Controls.Total != 3 || r.FailedBySeverity.Critical != 1 || r.FailedBySeverity.High != 1 || r.FailedBySeverity.Medium != 1 {
		t.Fatalf("resource aggregate: %+v", r)
	}
	evals, qerr := e.ComplianceEvaluations(scope, &Params{Limit: 50, ControlID: "C-0001", Status: "failed"})
	if qerr != nil || evals.Total != 1 {
		t.Fatalf("evaluations: %v %+v", qerr, evals)
	}
	if evals.Items[0].EvidenceState != "ready" {
		t.Fatalf("evidence state = %s want ready", evals.Items[0].EvidenceState)
	}
	evp, qerr := e.ComplianceEvidence(scope, &Params{Limit: 50}, evals.Items[0].ID)
	if qerr != nil {
		t.Fatal(qerr)
	}
	if evp.Total != 3 {
		t.Fatalf("evidence item total = %d, want 3 distinct paths", evp.Total)
	}
	for _, item := range evp.Items {
		if item.FixPath == nil || *item.FixPath == "" {
			t.Fatalf("missing fix path: %+v", item)
		}
	}
	// T14: generation mismatch withholds evidence, summary remains usable.
	mismatch := makeScan(scan.Add(-time.Minute * 5))
	data2 := buildComplianceData(p, []domain.ComplianceSummaryRecord{sum}, []domain.EvidenceScanRecord{mismatch}, cat, false, false)
	mgr2 := store.NewManager()
	publishComplianceSnapshot(mgr2, p, data2, fixedNow(), true)
	e2 := New(p, mgr2)
	e2.Now = fixedNow
	sum2, qerr := e2.ComplianceSummary(scope, &Params{Limit: 50})
	if qerr != nil || sum2.Data.Score == nil || sum2.Data.Score.ObservedScore == nil {
		t.Fatalf("summary with mismatched evidence must remain usable: %v %+v", qerr, sum2)
	}
	if sum2.Data.Evidence.Withheld != 3 {
		t.Fatalf("withheld count = %d, want 3", sum2.Data.Evidence.Withheld)
	}
	evals2, _ := e2.ComplianceEvaluations(scope, &Params{Limit: 50, Status: "failed"})
	if len(evals2.Items) != 3 {
		t.Fatalf("evaluations with withheld evidence: %+v", evals2)
	}
	for _, ev := range evals2.Items {
		if ev.EvidenceState != "withheld" {
			t.Fatalf("evaluation state = %s want withheld", ev.EvidenceState)
		}
		items, qerr := e2.ComplianceEvidence(scope, &Params{Limit: 50}, ev.ID)
		if qerr != nil || items.Total == 0 {
			t.Fatalf("withheld evidence must show explicit state/guidance: %v %+v", qerr, items)
		}
		hasWithheld := false
		for _, item := range items.Items {
			if item.Withheld {
				hasWithheld = true
			}
			if item.FailedPath != nil || item.FixPath != nil {
				t.Fatalf("unsafe raw paths must not leak: %+v", item)
			}
		}
		if !hasWithheld {
			t.Fatalf("withheld evidence must include a withheld marker: %+v", items.Items)
		}
	}
	// Forbidden optional evidence degrades without affecting scores.
	data3 := buildComplianceData(p, []domain.ComplianceSummaryRecord{sum}, nil, cat, false, true)
	mgr3 := store.NewManager()
	publishComplianceSnapshot(mgr3, p, data3, fixedNow(), true)
	e3 := New(p, mgr3)
	e3.Now = fixedNow
	res3, qerr := e3.ComplianceSummary(scope, &Params{Limit: 50})
	if qerr != nil || res3.Data.Score.ObservedScore == nil || *res3.Data.Score.ObservedScore != 0 {
		t.Fatalf("forbidden evidence summary: %v %+v", qerr, res3)
	}
	if res3.Data.Evidence.Unavailable != 3 {
		t.Fatalf("unavailable count = %d, want 3", res3.Data.Evidence.Unavailable)
	}
}
