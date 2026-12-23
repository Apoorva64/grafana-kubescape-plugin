package kubescape

import (
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/myorg/backend/pkg/policy"
)

func newTLSTestServer(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
}

func writeKubeconfig(t *testing.T, dir, yaml string) string {
	t.Helper()
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func profileForKubeconfig(t *testing.T, dir, path, mode string) *policy.Profile {
	t.Helper()
	cred := "credential:\n  kubeconfigPath: " + path + "\n  context: test\n  allowedRoot: " + dir + "\n"
	yaml := `profileId: test
clusterId: lab
appId: apoorva64-kubescape-app
kubeContextNamespace: default
connectionMode: ` + mode + `
` + cred + `policyGeneration: "1"
namespaceCeiling: [shop]
bindings:
  - role: Admin
    namespaces: [shop]
    clusterScoped: true
    unrestricted: true
    operate: true
`
	p, err := policy.ParseProfileForTest([]byte(yaml), filepath.Join(dir, "profile.yaml"))
	if err != nil {
		t.Fatalf("profile: %v", err)
	}
	return p
}

func baseKubeconfig(clusterExtra, userExtra string) string {
	return `apiVersion: v1
kind: Config
clusters:
  - name: test
    cluster:
      server: https://127.0.0.1:6443
      certificate-authority-data: ` + base64.StdEncoding.EncodeToString([]byte("dummy-ca")) + `
` + clusterExtra + `contexts:
  - name: test
    context:
      cluster: test
      user: test
current-context: test
users:
  - name: test
    user:
      token: test-token
` + userExtra
}

func TestBuildRESTConfigReadOnlyMounted(t *testing.T) {
	dir := t.TempDir()
	path := writeKubeconfig(t, dir, baseKubeconfig("", ""))
	p := profileForKubeconfig(t, dir, path, policy.ConnectionMounted)
	cfg, err := BuildRESTConfig(p)
	if err != nil {
		t.Fatalf("valid mounted config rejected: %v", err)
	}
	if cfg.Host != "https://127.0.0.1:6443" {
		t.Fatalf("host = %q", cfg.Host)
	}
	if cfg.QPS != 0 || cfg.Burst != 0 || cfg.Impersonate.UserName != "" {
		t.Fatalf("read-only config not bounded: %+v", cfg)
	}
}

func TestMountedKubeconfigSecurityRejections(t *testing.T) {
	cases := []struct {
		name string
		yaml string
	}{
		{"insecure tls", baseKubeconfig("      insecure-skip-tls-verify: true\n", "")},
		{"plain http", strings.Replace(baseKubeconfig("", ""), "https://127.0.0.1:6443", "http://127.0.0.1:6443", 1)},
		{"proxy", baseKubeconfig("      proxy-url: http://127.0.0.1:8080\n", "")},
		{"exec credential", baseKubeconfig("", "      exec:\n        command: /bin/sh\n        args: [\"-c\", \"echo hi\"]\n")},
		{"auth provider", baseKubeconfig("", "      auth-provider:\n        name: gcp\n")},
		{"basic auth", baseKubeconfig("", "      username: user\n      password: pass\n")},
		{"impersonation", baseKubeconfig("", "      as: system:admin\n")},
		{"missing auth", strings.Replace(baseKubeconfig("", ""), "      token: test-token\n", "", 1)},
		{"missing ca", strings.Replace(baseKubeconfig("", ""), "      certificate-authority-data: "+base64.StdEncoding.EncodeToString([]byte("dummy-ca"))+"\n", "", 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := writeKubeconfig(t, dir, tc.yaml)
			p := profileForKubeconfig(t, dir, path, policy.ConnectionMounted)
			if _, err := BuildRESTConfig(p); err == nil {
				t.Fatalf("unsafe kubeconfig accepted: %s", tc.name)
			} else if ae, ok := err.(*APIError); !ok || ae.Kind != ErrKindInvalidConfig {
				t.Fatalf("expected sanitized invalid_config error, got %T %v", err, err)
			}
		})
	}
}

func TestInClusterRejectsKubeconfig(t *testing.T) {
	dir := t.TempDir()
	yaml := `profileId: test
clusterId: lab
appId: apoorva64-kubescape-app
kubeContextNamespace: default
connectionMode: in-cluster
credential:
  kubeconfigPath: /tmp/foo
  context: test
  allowedRoot: /tmp
policyGeneration: "1"
namespaceCeiling: [shop]
bindings:
  - role: Admin
    namespaces: [shop]
    clusterScoped: true
    unrestricted: true
    operate: true
`
	if _, err := policy.ParseProfileForTest([]byte(yaml), filepath.Join(dir, "profile.yaml")); err == nil {
		t.Fatal("in-cluster credential profile accepted")
	}
}

func TestInClusterFallbackWithoutServiceEnv(t *testing.T) {
	dir := t.TempDir()
	token := filepath.Join(dir, "token")
	caPath := filepath.Join(dir, "ca.crt")
	server := newTLSTestServer(t)
	defer server.Close()
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(token, []byte("test-token"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	oldToken, oldCA := inClusterTokenFile, inClusterRootCAFile
	inClusterTokenFile, inClusterRootCAFile = token, caPath
	t.Cleanup(func() {
		inClusterTokenFile, inClusterRootCAFile = oldToken, oldCA
	})
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("KUBERNETES_SERVICE_PORT", "")

	p := &policy.Profile{
		ProfileID: "test", ClusterID: "lab", AppID: policy.PluginID,
		KubeContextNamespace: "default", ConnectionMode: policy.ConnectionInCluster,
		KubescapeNamespace: "kubescape", PolicyGeneration: "1",
		NamespaceCeiling: []string{"shop"},
		Bindings:         []policy.Binding{{Role: "Admin", Namespaces: []string{"shop"}, ClusterScoped: true, Unrestricted: true, Operate: true}},
		EvidenceMode:     policy.EvidenceModeDisabled,
		Sync:             policy.DefaultSyncConfig(), Limits: policy.DefaultLimitsConfig(),
	}
	cfg, err := BuildRESTConfig(p)
	if err != nil {
		t.Fatalf("fallback config: %v", err)
	}
	if cfg.Host != "https://kubernetes.default.svc:443" || cfg.BearerToken != "test-token" || cfg.BearerTokenFile != token || cfg.TLSClientConfig.CAFile != caPath {
		t.Fatalf("fallback config = %+v", cfg)
	}
	if cfg.QPS != 0 || cfg.Burst != 0 {
		t.Fatalf("bounded client settings lost: %+v", cfg)
	}
}
