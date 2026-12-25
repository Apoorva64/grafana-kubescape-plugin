package policy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validYAML(kubePath string, allowedRoot string) string {
	cred := ""
	if kubePath != "" {
		cred = "credential:\n  kubeconfigPath: " + kubePath + "\n  context: docker-desktop\n  allowedRoot: " + allowedRoot + "\n"
	}
	return `profileId: test-profile
clusterId: lab-01
appId: apoorva64-kubescape-app
kubeContextNamespace: default
connectionMode: ` + map[bool]string{true: "mounted-kubeconfig", false: "in-cluster"}[kubePath != ""] + `
kubescapeNamespace: kubescape
displayName: Lab
` + cred + `policyGeneration: "1"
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
}

func TestProfileValidationAndScope(t *testing.T) {
	p, err := ParseProfileForTest([]byte(validYAML("", "")), "/tmp/profile.yaml")
	if err != nil {
		t.Fatalf("valid profile rejected: %v", err)
	}
	scope, err := p.ResolveScope("Viewer", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(scope.Namespaces) != 1 || scope.Namespaces[0] != "shop" || scope.ClusterScoped || scope.Operate || scope.Unrestricted {
		t.Fatalf("viewer scope: %+v", scope)
	}
	if !scope.HasNamespace("shop") || scope.HasNamespace("edge") {
		t.Fatal("viewer namespace checks failed")
	}
	if _, err := p.ResolveScope("Viewer", []string{"edge"}, false); err != ErrForbidden {
		t.Fatalf("unauthorized requested namespace should fail closed, got %v", err)
	}
	if _, err := p.ResolveScope("Viewer", nil, true); err != ErrForbidden {
		t.Fatalf("viewer operate should be forbidden, got %v", err)
	}
	if _, err := p.ResolveScope("Unknown", nil, false); err != ErrForbidden {
		t.Fatalf("unknown role should be forbidden, got %v", err)
	}
	admin, err := p.ResolveScope("Admin", []string{"edge"}, true)
	if err != nil || !admin.Operate || !admin.Unrestricted || !admin.ClusterScoped || len(admin.Namespaces) != 1 || admin.Namespaces[0] != "edge" {
		t.Fatalf("admin scope: %+v err=%v", admin, err)
	}
	// Requested empty scope uses full grant, never unrestricted cluster.
	if len(admin.Namespaces) != 1 {
		t.Fatal("requested scope should narrow")
	}
	// Fingerprint changes when policy changes but not when only display name changes.
	fp1 := p.ProfileFingerprint()
	p2 := *p
	p2.DisplayName = "Other Label"
	if p2.ProfileFingerprint() != fp1 {
		t.Fatal("display name must not change policy fingerprint")
	}
	p2.PolicyGeneration = "2"
	if p2.ProfileFingerprint() == fp1 {
		t.Fatal("policy generation change must change fingerprint")
	}
}

func TestMountedKubeconfigPathValidation(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte("apiVersion: v1\nkind: Config\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := ParseProfileForTest([]byte(validYAML(filepath.Join(dir, "config"), dir)), filepath.Join(dir, "profile.yaml"))
	if err != nil {
		t.Fatalf("valid mounted path rejected: %v", err)
	}
	if p.Credential.Context != "docker-desktop" {
		t.Fatal("credential context lost")
	}
	// Path outside allowed root is rejected.
	other := t.TempDir()
	if _, err := ParseProfileForTest([]byte(validYAML(filepath.Join(other, "config"), dir)), filepath.Join(dir, "profile.yaml")); err == nil {
		t.Fatal("path outside allowed root accepted")
	}
	// Symlink escaping root is rejected via parent resolution.
	escape := filepath.Join(dir, "escape")
	if err := os.Symlink(other, escape); err != nil {
		t.Skip("symlink unavailable")
	}
	if err := os.WriteFile(filepath.Join(other, "config"), []byte("apiVersion: v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseProfileForTest([]byte(validYAML(filepath.Join(escape, "config"), dir)), filepath.Join(dir, "profile.yaml")); err == nil {
		t.Fatal("symlinked escape path accepted")
	}
}

func TestProfileRejectionsT23(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(string) string
	}{
		{"unknown field", func(s string) string { return s + "upload: /tmp/evil\n" }},
		{"dev-local disabled", func(s string) string {
			return strings.Replace(s, "connectionMode: in-cluster", "connectionMode: dev-local", 1)
		}},
		{"in-cluster credential", func(s string) string {
			return strings.Replace(s, "evidenceMode: sanitized", "credential:\n  kubeconfigPath: /tmp/k\n  context: c\n  allowedRoot: /tmp\nevidenceMode: sanitized", 1)
		}},
		{"arbitrary connection mode", func(s string) string {
			return strings.Replace(s, "connectionMode: in-cluster", "connectionMode: kubeconfig-upload", 1)
		}},
		{"duplicate binding", func(s string) string {
			return strings.Replace(s, "evidenceMode: sanitized", "  - role: Viewer\n    namespaces: [edge]\nevidenceMode: sanitized", 1)
		}},
		{"namespace outside ceiling", func(s string) string {
			return strings.Replace(s, "namespaces: [shop]", "namespaces: [payments]", 1)
		}},
		{"operate non-unrestricted", func(s string) string {
			return strings.Replace(s, "    unrestricted: true\n    operate: true", "    unrestricted: false\n    operate: true", 1)
		}},
		{"missing admin", func(s string) string {
			return strings.Replace(s, "  - role: Admin\n    namespaces: [shop, edge]\n    clusterScoped: true\n    unrestricted: true\n    operate: true\n", "", 1)
		}},
		{"empty ceiling", func(s string) string {
			return strings.Replace(s, "namespaceCeiling: [shop, edge]", "namespaceCeiling: []", 1)
		}},
		{"bad sync", func(s string) string { return s + "sync:\n  vmsIntervalSeconds: 1\n" }},
		{"bad limits", func(s string) string { return s + "limits:\n  requestsPerSecond: 999\n" }},
		{"wrong app id", func(s string) string {
			return strings.Replace(s, "appId: apoorva64-kubescape-app", "appId: other-app", 1)
		}},
		{"empty grafana namespace", func(s string) string {
			return strings.Replace(s, "kubeContextNamespace: default", "kubeContextNamespace: \"\"", 1)
		}},
	}
	base := validYAML("", "")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseProfileForTest([]byte(tc.mutate(base)), "/tmp/profile.yaml"); err == nil {
				t.Fatalf("invalid profile accepted: %s", tc.name)
			}
		})
	}
}

func TestDevLocalBuildTagParity(t *testing.T) {
	// In the production test build dev-local must be rejected.
	if DevLocalAllowed() {
		t.Fatal("dev-local must be disabled without the devlocal build tag")
	}
}

func TestParseProfileJSON(t *testing.T) {
	raw := []byte(`{
  "profileId":"json-profile",
  "clusterId":"json-cluster",
  "appId":"apoorva64-kubescape-app",
  "kubeContextNamespace":"default",
  "connectionMode":"in-cluster",
  "kubescapeNamespace":"kubescape",
  "policyGeneration":"1",
  "namespaceCeiling":["default","shop"],
  "bindings":[{"role":"Admin","namespaces":["default","shop"],"clusterScoped":true,"unrestricted":true,"operate":true}],
  "evidenceMode":"disabled"
}`)
	p, err := ParseProfileJSON(raw)
	if err != nil {
		t.Fatalf("valid json profile rejected: %v", err)
	}
	if p.ProfileID != "json-profile" || p.EvidenceMode != EvidenceModeDisabled || p.Limits.GETWorkers != DefaultLimitsConfig().GETWorkers {
		t.Fatalf("json profile = %+v", p)
	}
	if _, err := ParseProfileJSON([]byte(`{"profileId":"x","unknownField":true}`)); err == nil {
		t.Fatal("unknown json profile field accepted")
	}
	if _, err := ParseProfileJSON([]byte(`{"profileId":"x"}`)); err == nil {
		t.Fatal("incomplete json profile accepted")
	}
	if _, err := ParseProfileJSON([]byte(`{"profileId":"x"} extra`)); err == nil {
		t.Fatal("trailing json profile data accepted")
	}
}

func TestAllNamespacesWildcard(t *testing.T) {
	raw := strings.Replace(validYAML("", ""), "namespaceCeiling: [shop, edge]", "namespaceCeiling: [\"*\"]", 1)
	raw = strings.Replace(raw, "    namespaces: [shop, edge]", "    namespaces: [\"*\"]", 1)
	p, err := ParseProfileForTest([]byte(raw), "/tmp/profile.yaml")
	if err != nil {
		t.Fatalf("wildcard profile rejected: %v", err)
	}
	if !p.CeilingAllowsAllNamespaces() || !p.NamespaceCeilingAllows("anything") || p.NamespaceCeilingAllows("") {
		t.Fatal("wildcard ceiling helpers failed")
	}
	admin, err := p.ResolveScope("Admin", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	if !admin.AllNamespaces || !admin.HasNamespace("payments") || !admin.TargetAllowed("payments", false) || admin.TargetAllowed("", false) {
		t.Fatalf("wildcard admin scope = %+v", admin)
	}
	requested, err := p.ResolveScope("Admin", []string{"payments"}, false)
	if err != nil || requested.AllNamespaces || len(requested.Namespaces) != 1 || requested.Namespaces[0] != "payments" {
		t.Fatalf("requested wildcard scope = %+v err=%v", requested, err)
	}
	viewer, err := p.ResolveScope("Viewer", nil, false)
	if err != nil || viewer.AllNamespaces || len(viewer.Namespaces) != 1 || viewer.Namespaces[0] != "shop" {
		t.Fatalf("viewer scope under wildcard ceiling = %+v err=%v", viewer, err)
	}
	if _, err := p.ResolveScope("Viewer", []string{"edge"}, false); err != ErrForbidden {
		t.Fatalf("viewer must stay limited to shop: %v", err)
	}

	// A wildcard binding over an explicit ceiling grants exactly that ceiling.
	explicit := strings.Replace(validYAML("", ""), "    namespaces: [shop, edge]", "    namespaces: [\"*\"]", 1)
	pExplicit, err := ParseProfileForTest([]byte(explicit), "/tmp/profile.yaml")
	if err != nil {
		t.Fatalf("wildcard binding profile rejected: %v", err)
	}
	explicitAdmin, err := pExplicit.ResolveScope("Admin", nil, false)
	if err != nil || explicitAdmin.AllNamespaces || len(explicitAdmin.Namespaces) != 2 {
		t.Fatalf("wildcard binding over explicit ceiling = %+v err=%v", explicitAdmin, err)
	}
	if _, err := pExplicit.ResolveScope("Admin", []string{"payments"}, false); err != ErrForbidden {
		t.Fatalf("explicit ceiling must reject outside namespace: %v", err)
	}

	for name, bad := range map[string]string{
		"mixed ceiling": strings.Replace(validYAML("", ""), "namespaceCeiling: [shop, edge]", "namespaceCeiling: [\"*\", shop]", 1),
		"mixed binding": strings.Replace(validYAML("", ""), "    namespaces: [shop, edge]", "    namespaces: [\"*\", shop]", 1),
	} {
		if _, err := ParseProfileForTest([]byte(bad), "/tmp/profile.yaml"); err == nil {
			t.Fatalf("%s wildcard accepted", name)
		}
	}
}

func TestParseProfileJSONDetailedErrors(t *testing.T) {
	cases := []struct {
		raw  string
		want string
	}{
		{`{"profileId":"x","unknown":true}`, "unknown field unknown"},
		{`{"profileId":123}`, "field profileId has an invalid type"},
		{`{`, "malformed JSON"},
		{`{"profileId":"x"}`, "clusterId"},
	}
	for _, tc := range cases {
		_, err := ParseProfileJSON([]byte(tc.raw))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("ParseProfileJSON(%s) err=%v want containing %q", tc.raw, err, tc.want)
		}
	}
}

func TestGrafanaNamespaceIsRejected(t *testing.T) {
	raw := strings.Replace(validYAML("", ""), "kubeContextNamespace: default", "grafanaNamespace: default", 1)
	if _, err := ParseProfileForTest([]byte(raw), "/tmp/profile.yaml"); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("deprecated grafanaNamespace accepted in YAML: %v", err)
	}
	rawJSON := []byte(`{
  "profileId":"json-profile",
  "clusterId":"json-cluster",
  "appId":"apoorva64-kubescape-app",
  "grafanaNamespace":"default",
  "connectionMode":"in-cluster",
  "policyGeneration":"1",
  "namespaceCeiling":["default"],
  "bindings":[{"role":"Admin","namespaces":["default"],"clusterScoped":true,"unrestricted":true,"operate":true}]
}`)
	if _, err := ParseProfileJSON(rawJSON); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("deprecated grafanaNamespace accepted in JSON: %v", err)
	}
}

func TestHighScaleLimitsAccepted(t *testing.T) {
	raw := validYAML("", "") + `limits:
  requestsPerSecond: 100
  burst: 200
  getWorkers: 16
  heavyGetWorkers: 8
`
	p, err := ParseProfileForTest([]byte(raw), "/tmp/profile.yaml")
	if err != nil {
		t.Fatalf("high-scale limits rejected: %v", err)
	}
	if p.Limits.RequestsPerSecond != 100 || p.Limits.Burst != 200 || p.Limits.GETWorkers != 16 || p.Limits.HeavyGETWorkers != 8 {
		t.Fatalf("high-scale limits not preserved: %+v", p.Limits)
	}
	tooHigh := strings.Replace(raw, "requestsPerSecond: 100", "requestsPerSecond: 101", 1)
	if _, err := ParseProfileForTest([]byte(tooHigh), "/tmp/profile.yaml"); err == nil {
		t.Fatal("requestsPerSecond above cap accepted")
	}
	tooManyWorkers := strings.Replace(raw, "getWorkers: 16", "getWorkers: 17", 1)
	if _, err := ParseProfileForTest([]byte(tooManyWorkers), "/tmp/profile.yaml"); err == nil {
		t.Fatal("getWorkers above cap accepted")
	}
}
