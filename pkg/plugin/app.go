// Package plugin wires the Grafana SDK lifecycle to the read-only Kubernetes
// adapter, background reconciler and /v1 resource API.
package plugin

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/instancemgmt"
	"github.com/grafana/grafana-plugin-sdk-go/backend/log"
	"github.com/grafana/grafana-plugin-sdk-go/backend/resource/httpadapter"

	"go.opentelemetry.io/otel/attribute"

	"github.com/myorg/backend/pkg/api"
	"github.com/myorg/backend/pkg/catalog"
	"github.com/myorg/backend/pkg/domain"
	"github.com/myorg/backend/pkg/kubescape"
	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/query"
	"github.com/myorg/backend/pkg/store"
	"github.com/myorg/backend/pkg/syncer"
	"github.com/myorg/backend/pkg/telemetry"
)

const (
	defaultProfilePath = "/etc/apoorva64-kubescape-app/profile.yaml"
	profilePathEnv     = "KUBESCAPE_SECURITY_PROFILE"
	profilePollEvery   = 15 * time.Second
	disposeTimeout     = 5 * time.Second
)

var (
	_ backend.CallResourceHandler   = (*App)(nil)
	_ instancemgmt.InstanceDisposer = (*App)(nil)
	_ backend.CheckHealthHandler    = (*App)(nil)
)

type appSettingsConfig struct {
	ClusterName string
	Profile     *policy.Profile
}

func logConfigError(stage string, err error) {
	if err == nil {
		return
	}
	log.DefaultLogger.Error("apoorva64-kubescape-app configuration error", "stage", stage, "reason", err.Error())
}

func logConfigLoaded(source string, p *policy.Profile) {
	if p == nil {
		return
	}
	log.DefaultLogger.Info("apoorva64-kubescape-app configuration loaded",
		"source", source,
		"profileId", p.ProfileID,
		"clusterId", p.ClusterID,
		"kubeContextNamespace", p.KubeContextNamespace,
		"connectionMode", p.ConnectionMode,
		"evidenceMode", p.EvidenceMode,
		"ceilingEntries", len(p.NamespaceCeiling),
	)
}

type runtime struct {
	profile     *policy.Profile
	client      *kubescape.Client
	store       *store.Manager
	syncer      *syncer.Syncer
	engine      *query.Engine
	api         *api.Handler
	httpAdapter backend.CallResourceHandler
}

// App is one app instance (cache boundary) bound to a deployment profile.
type App struct {
	profilePath string
	clusterName string

	mu        sync.Mutex
	current   atomic.Pointer[runtime]
	configErr error
	closed    bool
	watchStop chan struct{}
	watchDone chan struct{}
}

// NewApp validates deployment policy, constructs bounded transports and starts
// background reconciliation without blocking on an initial inventory.
func NewApp(ctx context.Context, settings backend.AppInstanceSettings) (_ instancemgmt.Instance, retErr error) {
	ctx, span := telemetry.StartSpan(ctx, "kubescape.plugin.initialize")
	defer func() {
		code := ""
		if retErr != nil {
			code = "configuration_error"
		}
		telemetry.EndSpan(span, code)
	}()
	settingsConfig, err := parseAppSettings(settings.JSONData)
	if err != nil {
		logConfigError("parse_app_settings", err)
		return nil, err
	}
	explicitPath := strings.TrimSpace(os.Getenv(profilePathEnv))
	path := explicitPath
	if path == "" {
		path = defaultProfilePath
	}
	var baseProfile *policy.Profile
	fileBacked := false
	profileSource := "jsonData.profile"
	switch {
	case explicitPath != "":
		// An explicitly configured deployment profile remains supported and
		// takes precedence over plugin settings for backwards compatibility.
		// If that optional path is absent, fall back to jsonData when present.
		if _, statErr := os.Stat(explicitPath); statErr != nil && settingsConfig.Profile != nil {
			baseProfile = settingsConfig.Profile
			profileSource = "jsonData.profile (configured profile file is absent)"
		} else {
			baseProfile, err = policy.LoadProfile(explicitPath)
			if err != nil {
				logConfigError("load_profile_file", err)
				return nil, fmt.Errorf("configuration error: %w", err)
			}
			fileBacked = true
			profileSource = "KUBESCAPE_SECURITY_PROFILE file"
		}
	case settingsConfig.Profile != nil:
		// Profile configuration moved to Grafana plugin jsonData.
		baseProfile = settingsConfig.Profile
	default:
		baseProfile, err = policy.LoadProfile(path)
		if err != nil {
			logConfigError("load_default_profile_file", err)
			return nil, fmt.Errorf("configuration error: %w", err)
		}
		fileBacked = true
		profileSource = "default profile file"
	}
	profile := cloneProfile(baseProfile)
	if settingsConfig.ClusterName != "" {
		profile.DisplayName = settingsConfig.ClusterName
	}
	span.SetAttributes(
		attribute.String("kubescape.connection_mode", profile.ConnectionMode),
		attribute.String("kubescape.evidence_mode", profile.EvidenceMode),
	)
	app := &App{
		profilePath: path,
		clusterName: settingsConfig.ClusterName,
		watchStop:   make(chan struct{}),
		watchDone:   make(chan struct{}),
	}
	rt, err := buildRuntime(ctx, profile)
	if err != nil {
		logConfigError("build_runtime", err)
		return nil, fmt.Errorf("configuration error: %w", err)
	}
	app.current.Store(rt)
	rt.syncer.Start(context.Background())
	if fileBacked {
		go app.watchProfile()
	} else {
		close(app.watchDone)
	}
	logConfigLoaded(profileSource, profile)
	return app, nil
}

func cloneProfile(p *policy.Profile) *policy.Profile {
	if p == nil {
		return nil
	}
	cp := *p
	cp.NamespaceCeiling = append([]string(nil), p.NamespaceCeiling...)
	cp.Bindings = append([]policy.Binding(nil), p.Bindings...)
	for i := range cp.Bindings {
		cp.Bindings[i].Namespaces = append([]string(nil), p.Bindings[i].Namespaces...)
	}
	return &cp
}

func parseClusterName(raw string) (string, error) {
	name := strings.TrimSpace(raw)
	if name == "" {
		return "", nil
	}
	if utf8.RuneCountInString(name) > 80 {
		return "", errors.New("configuration error: clusterName exceeds 80 characters")
	}
	sanitized, truncated := domain.SanitizeText(name, 80)
	if truncated || sanitized == "" || sanitized != name {
		return "", errors.New("configuration error: clusterName contains unsupported characters")
	}
	return sanitized, nil
}

func parseAppSettings(raw json.RawMessage) (appSettingsConfig, error) {
	cfg := appSettingsConfig{}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return cfg, nil
	}
	var fields map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&fields); err != nil || fields == nil {
		return cfg, errors.New("configuration error: unsupported app settings")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return cfg, errors.New("configuration error: unsupported app settings")
	}
	if rawName, ok := fields["clusterName"]; ok {
		var name string
		if err := json.Unmarshal(rawName, &name); err != nil {
			return cfg, errors.New("configuration error: unsupported app settings")
		}
		parsed, err := parseClusterName(name)
		if err != nil {
			return cfg, err
		}
		cfg.ClusterName = parsed
		delete(fields, "clusterName")
	}
	if rawProfile, ok := fields["profile"]; ok {
		if len(fields) != 1 {
			return cfg, errors.New("configuration error: unsupported app settings")
		}
		profile, err := policy.ParseProfileJSON(rawProfile)
		if err != nil {
			return cfg, fmt.Errorf("configuration error: invalid profile configuration: %w", err)
		}
		cfg.Profile = profile
		return cfg, nil
	}
	if len(fields) > 0 {
		flat, err := json.Marshal(fields)
		if err != nil {
			return cfg, errors.New("configuration error: unsupported app settings")
		}
		profile, err := policy.ParseProfileJSON(flat)
		if err != nil {
			return cfg, fmt.Errorf("configuration error: invalid profile configuration: %w", err)
		}
		cfg.Profile = profile
	}
	return cfg, nil
}

func fileReadable(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func buildRuntime(ctx context.Context, profile *policy.Profile) (_ *runtime, retErr error) {
	_, span := telemetry.StartSpan(ctx, "kubescape.plugin.build_runtime",
		attribute.String("kubescape.connection_mode", profile.ConnectionMode),
	)
	defer func() {
		code := ""
		if retErr != nil {
			code = "configuration_error"
		}
		telemetry.EndSpan(span, code)
	}()
	cfg, err := kubescape.BuildRESTConfig(profile)
	if err != nil {
		logConfigError("build_rest_config", err)
		if profile != nil && profile.ConnectionMode == policy.ConnectionInCluster {
			log.DefaultLogger.Error("apoorva64-kubescape-app in-cluster configuration diagnostics",
				"hostEnvSet", strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST")) != "",
				"portEnvSet", strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_PORT")) != "",
				"tokenReadable", fileReadable("/var/run/secrets/kubernetes.io/serviceaccount/token"),
				"caReadable", fileReadable("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"),
			)
		}
		return nil, errors.New("deployment credential is unavailable or invalid")
	}
	client, err := kubescape.NewClient(cfg, profile.Limits)
	if err != nil {
		logConfigError("build_kube_client", err)
		return nil, errors.New("kubernetes client configuration is invalid")
	}
	cat, err := catalog.Load()
	if err != nil {
		client.CloseIdleConnections()
		logConfigError("load_catalog", err)
		return nil, errors.New("embedded catalog is invalid")
	}
	mgr := store.NewManager()
	sync, err := syncer.New(profile, client, cat, mgr)
	if err != nil {
		client.CloseIdleConnections()
		logConfigError("initialize_reconciler", err)
		return nil, errors.New("reconciler could not be initialized")
	}
	engine := query.New(profile, mgr)
	handler := api.NewHandler(profile, engine, mgr, sync, identityFromContext)
	handler.SetAudit(func(event, outcome string, fields api.AuditFields) {
		log.DefaultLogger.Info("apoorva64-kubescape-app audit",
			"event", event,
			"outcome", outcome,
			"role", fields.Role,
			"pluginId", fields.PluginID,
			"contextNamespace", fields.ContextNamespace,
			"expectedKubeContextNamespace", fields.ExpectedKubeContextNamespace,
			"expectedPluginId", fields.ExpectedPluginID,
			"reason", fields.DenialReason,
		)
	})
	mux := httpNewServeMux(handler)
	return &runtime{
		profile: profile, client: client, store: mgr, syncer: sync,
		engine: engine, api: handler, httpAdapter: httpadapter.New(mux),
	}, nil
}

func identityFromContext(ctx context.Context) api.Identity {
	pluginCtx := backend.PluginConfigFromContext(ctx)
	user := backend.UserFromContext(ctx)
	if user == nil {
		user = pluginCtx.User
	}
	ident := api.Identity{
		Namespace: pluginCtx.Namespace,
		PluginID:  pluginCtx.PluginID,
	}
	if user != nil {
		login := strings.TrimSpace(user.Login)
		if login != "" && !strings.EqualFold(login, "anonymous") {
			ident.HasUser = true
			ident.UserLogin = login
			ident.UserRole = strings.TrimSpace(user.Role)
		}
	}
	return ident
}

func (a *App) watchProfile() {
	defer close(a.watchDone)
	ticker := time.NewTicker(profilePollEvery)
	defer ticker.Stop()
	for {
		select {
		case <-a.watchStop:
			return
		case <-ticker.C:
		}
		a.reloadIfChanged()
	}
}

func (a *App) reloadIfChanged() {
	_, span := telemetry.StartSpan(context.Background(), "kubescape.plugin.reload_profile")
	result := "unchanged"
	var errCode string
	defer func() {
		span.SetAttributes(attribute.String("kubescape.reload.result", result))
		telemetry.EndSpan(span, errCode)
	}()
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		result = "closed"
		return
	}
	loaded, err := policy.LoadProfile(a.profilePath)
	if err != nil {
		logConfigError("reload_profile_file", err)
		result = "invalid_profile"
		errCode = "configuration_error"
		old := a.current.Swap(nil)
		a.configErr = errors.New("configuration error: deployment policy is unavailable or invalid")
		a.disposeRuntime(old)
		return
	}
	fresh := cloneProfile(loaded)
	if a.clusterName != "" {
		fresh.DisplayName = a.clusterName
	}
	old := a.current.Load()
	if old != nil && profilesEquivalent(old.profile, fresh) {
		a.configErr = nil
		return
	}
	rt, err := buildRuntime(context.Background(), fresh)
	if err != nil {
		logConfigError("reload_build_runtime", err)
		result = "runtime_error"
		errCode = "configuration_error"
		old = a.current.Swap(nil)
		a.configErr = err
		a.disposeRuntime(old)
		return
	}
	old = a.current.Swap(rt)
	a.configErr = nil
	rt.syncer.Start(context.Background())
	a.disposeRuntime(old)
	logConfigLoaded("reloaded profile file", fresh)
	result = "reloaded"
}

func profilesEquivalent(a, b *policy.Profile) bool {
	if a == nil || b == nil {
		return a == b
	}
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func (a *App) disposeRuntime(rt *runtime) {
	if rt == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), disposeTimeout)
	defer cancel()
	rt.syncer.Dispose(ctx)
	rt.client.CloseIdleConnections()
}

// CallResource dispatches /v1 requests to the active runtime and fails closed
// when configuration or policy is unavailable.
func (a *App) CallResource(ctx context.Context, req *backend.CallResourceRequest, sender backend.CallResourceResponseSender) error {
	rt := a.current.Load()
	if rt == nil {
		_, span := telemetry.StartSpan(ctx, "kubescape.api.request",
			attribute.String("http.request.method", "CALL"),
		)
		span.SetAttributes(
			attribute.String("kubescape.route", "configuration_error"),
			attribute.String("error.code", "invalid_config"),
			attribute.Int("http.response.status_code", http.StatusServiceUnavailable),
		)
		telemetry.EndSpan(span, "invalid_config")
		a.mu.Lock()
		msg := "Configuration is invalid or unavailable."
		if a.configErr == nil {
			msg = "The plugin is disposed."
		}
		a.mu.Unlock()
		body := []byte(`{"error":{"code":"invalid_config","message":"` + msg + `","requestId":"req-config"}}`)
		return sender.Send(&backend.CallResourceResponse{
			Status: 503,
			Headers: map[string][]string{
				"Content-Type":  {"application/json"},
				"Cache-Control": {"no-store"},
			},
			Body: body,
		})
	}
	return rt.httpAdapter.CallResource(ctx, req, sender)
}

// CheckHealth performs a bounded connectivity check through the SDK health
// mechanism. Health requests may be userless; they never expose credentials,
// paths or raw upstream errors.
func (a *App) CheckHealth(ctx context.Context, _ *backend.CheckHealthRequest) (*backend.CheckHealthResult, error) {
	ctx, span := telemetry.StartSpan(ctx, "kubescape.health_check")
	result := "error"
	var errCode string
	defer func() {
		span.SetAttributes(attribute.String("kubescape.health.result", result))
		telemetry.EndSpan(span, errCode)
	}()
	rt := a.current.Load()
	if rt == nil {
		errCode = "invalid_config"
		return &backend.CheckHealthResult{Status: backend.HealthStatusError, Message: "Configuration is invalid or unavailable."}, nil
	}
	timeout := time.Duration(rt.profile.Limits.HealthTimeoutSeconds) * time.Second
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	hctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if _, err := rt.client.Discover(hctx); err != nil {
		if kubescape.IsForbidden(err) {
			errCode = "source_access_denied"
			return &backend.CheckHealthResult{Status: backend.HealthStatusError, Message: "Storage access was denied. Check the read-only credential and RBAC."}, nil
		}
		errCode = "source_unavailable"
		return &backend.CheckHealthResult{Status: backend.HealthStatusError, Message: "Kubescape Storage is unreachable."}, nil
	}
	result = "ok"
	message := "Storage reachable."
	if v := rt.store.Vulnerabilities(); v != nil && len(v.Data.Observations) == 0 {
		if c := rt.store.Compliance(); c != nil && len(c.Data.Resources) == 0 {
			message = "Storage reachable. No scan records observed."
		}
	}
	return &backend.CheckHealthResult{Status: backend.HealthStatusOk, Message: message}, nil
}

// Dispose cancels new and in-flight work, drains workers with a tested
// shutdown deadline and releases transports.
func (a *App) Dispose() {
	a.mu.Lock()
	if a.closed {
		a.mu.Unlock()
		return
	}
	a.closed = true
	select {
	case <-a.watchStop:
	default:
		close(a.watchStop)
	}
	a.mu.Unlock()
	<-a.watchDone
	a.mu.Lock()
	rt := a.current.Swap(nil)
	a.mu.Unlock()
	a.disposeRuntime(rt)
}
