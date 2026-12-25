package domain

import (
	"strings"
	"testing"
	"time"
)

func TestSanitizeFieldPathAllowsSafeMapKeys(t *testing.T) {
	valid := []string{
		"spec.template.spec.containers[0].securityContext.privileged",
		"metadata.labels[pod-security.kubernetes.io/enforce]",
		"spec.template.metadata.labels[app.kubernetes.io/name]",
		"metadata.annotations[kubescape.io/rule]",
	}
	for _, raw := range valid {
		got, ok := SanitizeFieldPath(raw)
		if !ok || got != raw {
			t.Fatalf("SanitizeFieldPath(%q) = %q, %v; want accepted", raw, got, ok)
		}
	}
	invalid := []string{
		"metadata.labels[pod-security.kubernetes.io/enforce]=baseline",
		"metadata.labels[pod security]",
		"spec.containers[0].image; rm -rf /",
		"metadata.labels[\"quoted\"]",
	}
	for _, raw := range invalid {
		if got, ok := SanitizeFieldPath(raw); ok {
			t.Fatalf("SanitizeFieldPath(%q) = %q; want rejected", raw, got)
		}
	}
}

func TestResolveEvidenceRuleOnlyLabelPathsAndUnsafePaths(t *testing.T) {
	scan := time.Date(2026, 12, 25, 4, 28, 0, 0, time.UTC)
	summary := ComplianceSummaryRecord{
		Key: "shop/deployment-web", UID: "uid-summary", RV: "1", StorageNamespace: "shop", Name: "deployment-web",
		TargetKind: "Deployment", TargetAPIGroup: "apps", TargetAPIVersion: "v1",
		TargetNamespace: "shop", TargetName: "web", ScanTime: &scan, SpecValid: true,
		Controls: []RawControlEvaluation{
			{ControlID: "C-0057", Severity: "High", Status: "failed"},
			{ControlID: "C-0193", Severity: "High", Status: "failed"},
			{ControlID: "C-0003", Severity: "High", Status: "failed"},
		},
	}
	evidenceScan := EvidenceScanRecord{
		Key: "shop/deployment-web", UID: "uid-scan", RV: "2", StorageNamespace: "shop", Name: "deployment-web",
		TargetKind: "Deployment", TargetAPIGroup: "apps", TargetAPIVersion: "v1",
		TargetNamespace: "shop", TargetName: "web", ScanTime: &scan, SpecValid: true,
		Controls: []RawControlEvidence{
			{ControlID: "C-0057", Rules: []RawRuleEvidence{{
				RuleName: "rule-privilege-escalation",
				Paths:    []RawPathEvidence{{}},
			}}},
			{ControlID: "C-0193", Rules: []RawRuleEvidence{{
				RuleName: "pod-security-admission-baseline-applied-1",
				Paths: []RawPathEvidence{{
					FixPath:    "metadata.labels[pod-security.kubernetes.io/enforce]",
					FixValue:   "SECRET_VALUE",
					FixCommand: "rm -rf /",
				}},
			}}},
			{ControlID: "C-0003", Rules: []RawRuleEvidence{{
				RuleName: "unsafe-rule",
				Paths:    []RawPathEvidence{{FixCommand: "rm -rf /"}},
			}}},
		},
	}
	catalog := CatalogView{
		Revision: "cat-rev",
		Controls: map[string]ControlDefinition{
			"C-0057": {ID: "C-0057", Name: "Privileged container", Remediation: "Reviewed guidance."},
			"C-0193": {ID: "C-0193", Name: "Admission control", Remediation: "Reviewed guidance."},
			"C-0003": {ID: "C-0003", Name: "Unsafe test", Remediation: "Reviewed guidance."},
		},
		AllControls: []string{"C-0057", "C-0193", "C-0003"},
	}
	data := BuildComplianceSnapshot(ComplianceInput{
		ClusterID: "cluster-test", Summaries: []ComplianceSummaryRecord{summary},
		EvidenceScans: []EvidenceScanRecord{evidenceScan}, Catalog: catalog,
	})
	byControl := map[string]EvaluationRecord{}
	for _, rec := range data.Evaluations {
		byControl[rec.ControlID] = rec
	}

	ruleOnly := byControl["C-0057"]
	if ruleOnly.EvidenceState != EvidenceReady || len(ruleOnly.Evidence) != 1 {
		t.Fatalf("rule-only evidence: state=%s items=%+v", ruleOnly.EvidenceState, ruleOnly.Evidence)
	}
	if ruleOnly.Evidence[0].RuleName == nil || *ruleOnly.Evidence[0].RuleName != "rule-privilege-escalation" {
		t.Fatalf("rule-only evidence missing rule name: %+v", ruleOnly.Evidence[0])
	}

	labelPath := byControl["C-0193"]
	if labelPath.EvidenceState != EvidenceReady || len(labelPath.Evidence) != 1 {
		t.Fatalf("label path evidence: state=%s items=%+v", labelPath.EvidenceState, labelPath.Evidence)
	}
	if labelPath.Evidence[0].FixPath == nil || *labelPath.Evidence[0].FixPath != "metadata.labels[pod-security.kubernetes.io/enforce]" {
		t.Fatalf("label path not preserved: %+v", labelPath.Evidence[0])
	}
	for _, item := range labelPath.Evidence {
		if item.FailedPath != nil || item.FixPath != nil {
			if strings.Contains(*item.FixPath, "SECRET_VALUE") || strings.Contains(*item.FixPath, "rm -rf") {
				t.Fatalf("unsafe value leaked into evidence: %+v", item)
			}
		}
	}

	unsafe := byControl["C-0003"]
	if unsafe.EvidenceState != EvidenceWithheld {
		t.Fatalf("unsafe evidence state=%s, want withheld", unsafe.EvidenceState)
	}
	if len(unsafe.Evidence) == 0 || !unsafe.Evidence[0].Withheld {
		t.Fatalf("unsafe evidence must include withheld marker and guidance: %+v", unsafe.Evidence)
	}
	if len(unsafe.Evidence) < 2 || unsafe.Evidence[1].Guidance == nil || *unsafe.Evidence[1].Guidance != "Reviewed guidance." {
		t.Fatalf("unsafe evidence must keep catalog guidance: %+v", unsafe.Evidence)
	}
}

func TestResolveEvidenceDisambiguatesDuplicateScanBySourceKey(t *testing.T) {
	scan := time.Date(2026, 12, 25, 4, 28, 0, 0, time.UTC)
	summary := ComplianceSummaryRecord{
		Key: "shop/serviceaccount-app", UID: "uid-summary", RV: "1", StorageNamespace: "shop", Name: "serviceaccount-app",
		TargetKind: "ServiceAccount", TargetNamespace: "shop", TargetName: "app", ScanTime: &scan, SpecValid: true,
		Controls: []RawControlEvaluation{{ControlID: "C-0188", Severity: "High", Status: "failed"}},
	}
	normalScan := EvidenceScanRecord{
		Key: "shop/serviceaccount-app", UID: "uid-normal", RV: "2", StorageNamespace: "shop", Name: "serviceaccount-app",
		TargetKind: "ServiceAccount", TargetNamespace: "shop", TargetName: "app", ScanTime: &scan, SpecValid: true,
		Controls: []RawControlEvidence{{ControlID: "C-0188", Rules: []RawRuleEvidence{{
			RuleName: "rule-normal", Paths: []RawPathEvidence{{FailedPath: "metadata.name"}},
		}}}},
	}
	rbacScan := EvidenceScanRecord{
		Key: "shop/serviceaccount-app-clusterrole-role-binding", UID: "uid-rbac", RV: "3", StorageNamespace: "shop", Name: "serviceaccount-app-clusterrole-role-binding",
		TargetKind: "ServiceAccount", TargetNamespace: "shop", TargetName: "app", ScanTime: &scan, SpecValid: true,
		Controls: []RawControlEvidence{{ControlID: "C-0188", Rules: []RawRuleEvidence{{
			RuleName: "rule-rbac", Paths: []RawPathEvidence{{FailedPath: "metadata.labels[rbac]"}},
		}}}},
	}
	catalog := CatalogView{
		Revision:    "cat-rev",
		Controls:    map[string]ControlDefinition{"C-0188": {ID: "C-0188", Name: "RBAC test", Remediation: "Guidance."}},
		AllControls: []string{"C-0188"},
	}
	data := BuildComplianceSnapshot(ComplianceInput{
		ClusterID: "cluster-test", Summaries: []ComplianceSummaryRecord{summary},
		EvidenceScans: []EvidenceScanRecord{rbacScan, normalScan}, Catalog: catalog,
	})
	if len(data.Evaluations) != 1 {
		t.Fatalf("evaluations: %+v", data.Evaluations)
	}
	rec := data.Evaluations[0]
	if rec.EvidenceState != EvidenceReady || len(rec.Evidence) != 1 || rec.Evidence[0].RuleName == nil || *rec.Evidence[0].RuleName != "rule-normal" {
		t.Fatalf("duplicate scan disambiguation: state=%s evidence=%+v", rec.EvidenceState, rec.Evidence)
	}
}
