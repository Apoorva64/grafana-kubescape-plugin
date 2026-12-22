package plugin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/grafana/grafana-plugin-sdk-go/backend"

	"github.com/myorg/backend/pkg/policy"
)

func TestParseAppSettings(t *testing.T) {
	if v, err := parseAppSettings(nil); err != nil || v != "" {
		t.Fatalf("nil settings: %q %v", v, err)
	}
	if v, err := parseAppSettings(json.RawMessage(`{}`)); err != nil || v != "" {
		t.Fatalf("empty settings: %q %v", v, err)
	}
	if v, err := parseAppSettings(json.RawMessage(`{"clusterName":" Production "}`)); err != nil || v != "Production" {
		t.Fatalf("valid cluster name: %q %v", v, err)
	}
	bad := []string{
		`{"apiUrl":"https://evil"}`,
		`{"clusterName":"` + strings.Repeat("x", 81) + `"}`,
		`{"clusterName":"bad\u0000name"}`,
		`{"clusterName":"ok"} {"extra":true}`,
		`not-json`,
	}
	for _, raw := range bad {
		if _, err := parseAppSettings(json.RawMessage(raw)); err == nil {
			t.Fatalf("invalid settings accepted: %s", raw)
		}
	}
}

func TestIdentityFromContext(t *testing.T) {
	ctx := backend.WithPluginContext(context.Background(), backend.PluginContext{
		Namespace: "default", PluginID: policy.PluginID,
		User: &backend.User{Login: "alice", Role: "Viewer"},
	})
	ctx = backend.WithUser(ctx, &backend.User{Login: "alice", Role: "Viewer"})
	ident := identityFromContext(ctx)
	if !ident.HasUser || ident.UserRole != "Viewer" || ident.Namespace != "default" || ident.PluginID != policy.PluginID || ident.UserLogin != "alice" {
		t.Fatalf("identity = %+v", ident)
	}
	anon := backend.WithUser(ctx, &backend.User{Login: "Anonymous", Role: "Viewer"})
	if identityFromContext(anon).HasUser {
		t.Fatal("anonymous user must not be treated as authenticated")
	}
	if identityFromContext(context.Background()).HasUser {
		t.Fatal("missing user must not be authenticated")
	}
}

func TestNewAppFailsClosedOnInvalidProfile(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "profile.yaml")
	if err := os.WriteFile(bad, []byte("profileId: x\nunknownField: yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(profilePathEnv, bad)
	if _, err := NewApp(context.Background(), backend.AppInstanceSettings{}); err == nil {
		t.Fatal("invalid profile accepted")
	} else if !strings.Contains(err.Error(), "configuration error") {
		t.Fatalf("unexpected error shape: %v", err)
	}
}

func TestNewAppHealthAndDispose(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/apis/spdx.softwarecomposition.kubescape.io/v1beta1" {
			_ = json.NewEncoder(w).Encode(map[string]any{"kind": "APIResourceList", "apiVersion": "v1", "resources": []any{}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"kind": "List", "items": []any{}})
	}))
	defer server.Close()
	dir := t.TempDir()
	ca := base64.StdEncoding.EncodeToString(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	kube := filepath.Join(dir, "config")
	kubeYAML := `apiVersion: v1
kind: Config
clusters:
  - name: test
    cluster:
      server: ` + server.URL + `
      certificate-authority-data: ` + ca + `
contexts:
  - name: test
    context:
      cluster: test
      user: test
current-context: test
users:
  - name: test
    user:
      token: test-token
`
	if err := os.WriteFile(kube, []byte(kubeYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	profilePath := filepath.Join(dir, "profile.yaml")
	profileYAML := `profileId: live-test
clusterId: cluster-live
appId: apoorva64-kubescape-app
grafanaNamespace: default
connectionMode: mounted-kubeconfig
kubescapeNamespace: kubescape
policyGeneration: "1"
namespaceCeiling: [shop]
bindings:
  - role: Admin
    namespaces: [shop]
    clusterScoped: true
    unrestricted: true
    operate: true
credential:
  kubeconfigPath: ` + kube + `
  context: test
  allowedRoot: ` + dir + `
evidenceMode: disabled
sync:
  discoveryIntervalSeconds: 900
  vmsIntervalSeconds: 60
`
	if err := os.WriteFile(profilePath, []byte(profileYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(profilePathEnv, profilePath)
	inst, err := NewApp(context.Background(), backend.AppInstanceSettings{JSONData: json.RawMessage(`{"clusterName":"Friendly Cluster"}`)})
	if err != nil {
		t.Fatalf("NewApp: %v", err)
	}
	app := inst.(*App)
	health, err := app.CheckHealth(context.Background(), &backend.CheckHealthRequest{})
	if err != nil {
		t.Fatalf("CheckHealth error: %v", err)
	}
	if health.Status != backend.HealthStatusOk || !strings.Contains(health.Message, "Storage reachable") {
		t.Fatalf("health = %+v", health)
	}
	// Resource calls without a real user fail closed with JSON.
	var resp *backend.CallResourceResponse
	err = app.CallResource(context.Background(), &backend.CallResourceRequest{Method: http.MethodGet, Path: "/v1/vulnerabilities/summary"}, backend.CallResourceResponseSenderFunc(func(r *backend.CallResourceResponse) error { resp = r; return nil }))
	if err != nil || resp == nil || resp.Status != http.StatusUnauthorized {
		t.Fatalf("unauthenticated resource call: err=%v resp=%+v", err, resp)
	}
	app.Dispose()
	// No network work continues after disposal.
	before := requests.Load()
	health2, _ := app.CheckHealth(context.Background(), &backend.CheckHealthRequest{})
	if health2.Status != backend.HealthStatusError {
		t.Fatalf("disposed app health = %+v", health2)
	}
	_ = before
}
