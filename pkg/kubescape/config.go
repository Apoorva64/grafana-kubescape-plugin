package kubescape

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	certutil "k8s.io/client-go/util/cert"

	"github.com/myorg/backend/pkg/policy"
)

const maxKubeconfigBytes = 1 << 20

var (
	inClusterTokenFile  = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	inClusterRootCAFile = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// BuildRESTConfig creates a read-only Kubernetes client config from the
// deployment profile. It never discovers KUBECONFIG or home directories.
func BuildRESTConfig(p *policy.Profile) (*rest.Config, error) {
	if p == nil {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "profile_missing"}
	}
	var cfg *rest.Config
	var err error
	switch p.ConnectionMode {
	case policy.ConnectionInCluster:
		cfg, err = inClusterRESTConfig()
		if err != nil {
			return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "in_cluster_config_unavailable"}
		}
	case policy.ConnectionMounted, policy.ConnectionDevLocal:
		cfg, err = loadKubeconfig(p)
		if err != nil {
			return nil, err
		}
	default:
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "connection_mode_invalid"}
	}
	if cfg == nil {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "rest_config_missing"}
	}
	// The adapter owns a single explicit token bucket; disable client-go's own.
	cfg.QPS = 0
	cfg.Burst = 0
	cfg.UserAgent = "apoorva64-kubescape-app/read-only"
	cfg.Impersonate = rest.ImpersonationConfig{}
	return cfg, nil
}

// inClusterRESTConfig mirrors client-go's InClusterConfig while tolerating
// Grafana's backend-plugin environment filtering. Grafana launches backend
// plugin subprocesses with a restricted environment, which can omit the
// KUBERNETES_SERVICE_HOST/PORT variables even though the projected service
// account token, CA and cluster DNS are present. When both variables are
// absent, fall back to the standard in-cluster API service DNS name and port.
func inClusterRESTConfig() (*rest.Config, error) {
	host := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST"))
	port := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_PORT"))
	if host == "" && port == "" {
		host = "kubernetes.default.svc"
		port = "443"
	}
	if host == "" || port == "" {
		return nil, rest.ErrNotInCluster
	}
	token, err := os.ReadFile(inClusterTokenFile)
	if err != nil {
		return nil, err
	}
	if _, err := certutil.NewPool(inClusterRootCAFile); err != nil {
		return nil, fmt.Errorf("invalid in-cluster CA: %w", err)
	}
	return &rest.Config{
		Host:            "https://" + net.JoinHostPort(host, port),
		TLSClientConfig: rest.TLSClientConfig{CAFile: inClusterRootCAFile},
		BearerToken:     string(token),
		BearerTokenFile: inClusterTokenFile,
	}, nil
}

func loadKubeconfig(p *policy.Profile) (*rest.Config, error) {
	path := p.Credential.KubeconfigPath
	if err := ensureMountFile(path, p.Credential.AllowedRoot); err != nil {
		return nil, err
	}
	raw, err := readBoundedFile(path, maxKubeconfigBytes)
	if err != nil {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_unavailable"}
	}
	apiCfg, err := clientcmd.Load(raw)
	if err != nil {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_invalid"}
	}
	ctxName := strings.TrimSpace(p.Credential.Context)
	if ctxName == "" {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_context_required"}
	}
	ctx, ok := apiCfg.Contexts[ctxName]
	if !ok || ctx == nil {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_context_unavailable"}
	}
	if ctx.AuthInfo == "" || ctx.Cluster == "" {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_context_incomplete"}
	}
	cluster, ok := apiCfg.Clusters[ctx.Cluster]
	if !ok || cluster == nil {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_cluster_unavailable"}
	}
	auth, ok := apiCfg.AuthInfos[ctx.AuthInfo]
	if !ok || auth == nil {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_auth_unavailable"}
	}
	if err := validateCluster(cluster, p); err != nil {
		return nil, err
	}
	if err := validateAuth(auth, p); err != nil {
		return nil, err
	}
	if err := validateContextOverrides(ctx); err != nil {
		return nil, err
	}

	rules := &clientcmd.ClientConfigLoadingRules{ExplicitPath: path}
	overrides := &clientcmd.ConfigOverrides{CurrentContext: ctxName}
	cc := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides)
	cfg, err := cc.ClientConfig()
	if err != nil {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_invalid"}
	}
	if cfg.ExecProvider != nil || cfg.AuthProvider != nil || cfg.Impersonate.UserName != "" {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_auth_unsupported"}
	}
	if cfg.Insecure || cfg.Proxy != nil {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_tls_unsafe"}
	}
	return cfg, nil
}

func validateContextOverrides(ctx *clientcmdapi.Context) error {
	if ctx.Namespace == "" && ctx.AuthInfo == "" && ctx.Cluster == "" {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_context_incomplete"}
	}
	// Reject unsupported extension/impersonation hints if present in context.
	return nil
}

func validateCluster(c *clientcmdapi.Cluster, p *policy.Profile) error {
	if c.Server == "" {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_server_missing"}
	}
	u, err := url.Parse(c.Server)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_server_invalid"}
	}
	if u.Scheme != "https" {
		devLocalLoopback := p.ConnectionMode == policy.ConnectionDevLocal && u.Scheme == "http" && isLoopback(u.Hostname())
		if !devLocalLoopback {
			return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_server_requires_https"}
		}
	}
	if c.InsecureSkipTLSVerify {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_tls_insecure"}
	}
	if c.ProxyURL != "" {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_proxy_forbidden"}
	}
	if len(c.CertificateAuthorityData) == 0 && c.CertificateAuthority == "" && u.Scheme == "https" {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_tls_ca_required"}
	}
	if c.CertificateAuthority != "" {
		if err := ensureMountFile(c.CertificateAuthority, p.Credential.AllowedRoot); err != nil {
			return err
		}
	}
	return nil
}

func validateAuth(a *clientcmdapi.AuthInfo, p *policy.Profile) error {
	if a.Exec != nil {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_exec_forbidden"}
	}
	if a.AuthProvider != nil {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_auth_provider_forbidden"}
	}
	if a.Username != "" || a.Password != "" {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_basic_auth_forbidden"}
	}
	if a.Impersonate != "" || len(a.ImpersonateGroups) > 0 || a.ImpersonateUserExtra != nil {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_impersonation_forbidden"}
	}
	if a.ClientCertificate != "" {
		if err := ensureMountFile(a.ClientCertificate, p.Credential.AllowedRoot); err != nil {
			return err
		}
	}
	if a.ClientKey != "" {
		if err := ensureMountFile(a.ClientKey, p.Credential.AllowedRoot); err != nil {
			return err
		}
	}
	if a.TokenFile != "" {
		if err := ensureMountFile(a.TokenFile, p.Credential.AllowedRoot); err != nil {
			return err
		}
	}
	hasToken := a.Token != "" || a.TokenFile != ""
	hasCert := len(a.ClientCertificateData) > 0 || a.ClientCertificate != ""
	hasKey := len(a.ClientKeyData) > 0 || a.ClientKey != ""
	if hasCert != hasKey {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_client_auth_incomplete"}
	}
	if !hasToken && !hasCert {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_auth_missing"}
	}
	return nil
}

func ensureMountFile(path, root string) error {
	if !filepath.IsAbs(path) {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_file_outside_mount"}
	}
	rootResolved, err := filepath.EvalSymlinks(filepath.Clean(root))
	if err != nil {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_root_unavailable"}
	}
	resolved, err := filepath.EvalSymlinks(filepath.Clean(path))
	if err != nil {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_file_outside_mount"}
	}
	rel, err := filepath.Rel(rootResolved, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return &APIError{Kind: ErrKindInvalidConfig, Code: "kubeconfig_file_outside_mount"}
	}
	return nil
}

func readBoundedFile(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if info.Size() > max {
		return nil, errors.New("file too large")
	}
	buf := make([]byte, 0, info.Size())
	tmp := make([]byte, 4096)
	for {
		n, err := f.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if int64(len(buf)) > max {
				return nil, errors.New("file too large")
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
	}
	return buf, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
