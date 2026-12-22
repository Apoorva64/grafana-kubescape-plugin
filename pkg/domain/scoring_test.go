package domain

import (
	"math"
	"testing"
)

func TestComputeScoreWorkedExample(t *testing.T) {
	// T10: four scored controls, skipped-only and absent catalog members.
	counts := map[string]EvalCounts{
		"C-0001": {Passed: 99, Failed: 1, Total: 100},
		"C-0002": {Passed: 98, Failed: 2, Total: 100},
		"C-0003": {Passed: 97, Failed: 3, Total: 100},
		"C-0004": {Passed: 100, Failed: 0, Total: 100},
		"C-0005": {Skipped: 30, Total: 30},
	}
	selected := []string{"C-0001", "C-0002", "C-0003", "C-0004", "C-0005", "C-0006"}
	n := 6
	res := ComputeScore(selected, counts, &n, "catalog-reconstructed", 4)
	if res.ObservedScore == nil || math.Abs(*res.ObservedScore-98.5) > 1e-9 {
		t.Fatalf("observed score = %v, want 98.5", res.ObservedScore)
	}
	if res.FullyPassedPercent == nil || math.Abs(*res.FullyPassedPercent-25) > 1e-9 {
		t.Fatalf("fully passed = %v, want 25", res.FullyPassedPercent)
	}
	if res.EvaluatedControls != 4 || res.ObservedControls != 5 || res.SkippedOnlyControls != 1 || res.NoDataControls != 1 {
		t.Fatalf("unexpected control counters: %+v", res)
	}
	if res.FailedEvaluations != 6 || res.FailedControls != 3 || res.FullyPassedControls != 1 || res.UnscoredControls != 2 {
		t.Fatalf("unexpected failed/unscored counters: %+v", res)
	}
	if res.ControlCoveragePercent == nil || math.Abs(*res.ControlCoveragePercent-66.67) > 0.001 {
		t.Fatalf("coverage = %v, want 66.67", res.ControlCoveragePercent)
	}
	if res.UpstreamScore != nil {
		t.Fatalf("upstream score must remain nil")
	}
}

func TestComputeScoreUpstreamDivergence(t *testing.T) {
	// T11: documented difference with upstream arithmetic. A control with 8
	// passed, 2 failed and 2 skipped resource IDs gives observed 80%, while
	// upstream counts the skipped IDs in the denominator (8/12 = 66.67%).
	counts := map[string]EvalCounts{
		"C-0007": {Passed: 8, Failed: 2, Skipped: 2, Total: 12},
	}
	n := 1
	res := ComputeScore([]string{"C-0007"}, counts, &n, "catalog-reconstructed", 1)
	if res.ObservedScore == nil || math.Abs(*res.ObservedScore-80) > 1e-9 {
		t.Fatalf("observed score = %v, want 80", res.ObservedScore)
	}
	upstream := Round2(100 * 8.0 / 12.0)
	if math.Abs(upstream-66.67) > 1e-9 {
		t.Fatalf("upstream comparison arithmetic = %v, want 66.67", upstream)
	}
	// A passed control with no resource IDs is 100% upstream but unscored in
	// observation-only reconstruction.
	countsEmpty := map[string]EvalCounts{"C-0008": {}}
	res2 := ComputeScore([]string{"C-0008"}, countsEmpty, &n, "catalog-reconstructed", 0)
	if res2.ObservedScore != nil {
		t.Fatalf("passed-with-zero-ids observed score must be null, got %v", *res2.ObservedScore)
	}
}

func TestNormalizationT08(t *testing.T) {
	if NormalizeSeverity("NEGLIGIBLE") != SeverityNegligible || NormalizeSeverity("bogus") != SeverityUnknown {
		t.Fatal("severity normalization failed")
	}
	zero := 0.0
	cv := SelectCVSS([]CvssEvidence{{BaseScore: zero, Version: "3.1", Vector: "v", Source: "s"}})
	if cv == nil || cv.BaseScore != 0 {
		t.Fatal("zero CVSS must be preserved")
	}
	fixable, state, versions, _ := EvaluateSingleFix("fixed", []string{"2.0", "1.0", "2.0"})
	if fixable == nil || !*fixable || state != "fixed" || len(versions) != 2 {
		t.Fatalf("fix normalization failed: %v %q %v", fixable, state, versions)
	}
	fixable, _, _, _ = EvaluateSingleFix("wont-fix", []string{"1.2"})
	if fixable != nil {
		t.Fatal("contradictory fix state must be unknown")
	}
	adv1, ok := AdvisoryIdentityFor("c", "nvd", "CVE-2021-0001")
	if !ok {
		t.Fatal("cve identity failed")
	}
	adv2, _ := AdvisoryIdentityFor("c", "other", "CVE-2021-0001")
	if adv1.Key != adv2.Key {
		t.Fatal("CVE identity must not depend on provider")
	}
}
