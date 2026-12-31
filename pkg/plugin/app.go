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
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/grafana/grafana-plugin-sdk-go/backend"
	"github.com/grafana/grafana-plugin-sdk-go/backend/instancemgmt"
	"github.com/grafana/grafana-plugin-sdk-go/backend/log"
	"github.com/grafana/grafana-plugin-sdk-go/backend/resource/httpadapter"

	"go.opentelemetry.io/otel/attribute"

	"github.com/myorg/backend/pkg/api"
	"github.com/myorg/backend/pkg/api/dto"
	"github.com/myorg/backend/pkg/catalog"
	"github.com/myorg/backend/pkg/domain"
	"github.com/myorg/backend/pkg/kubescape"
	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/query"
	"github.com/myorg/backend/pkg/store"
	"github.com/myorg/backend/pkg/syncer"
	"github.com/myorg/backend/pkg/telemetry"
)

const disposeTimeout = 5 * time.Second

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
	mu      sync.Mutex
	current atomic.Pointer[runtime]
	closed  bool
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
	if settingsConfig.Profile == nil {
		err := errors.New("configuration error: profile settings are required in plugin jsonData")
		logConfigError("load_profile_settings", err)
		return nil, err
	}
	profile := cloneProfile(settingsConfig.Profile)
	if settingsConfig.ClusterName != "" {
		profile.DisplayName = settingsConfig.ClusterName
	}
	span.SetAttributes(
		attribute.String("kubescape.connection_mode", profile.ConnectionMode),
		attribute.String("kubescape.evidence_mode", profile.EvidenceMode),
	)
	app := &App{}
	rt, err := buildRuntime(ctx, profile)
	if err != nil {
		logConfigError("build_runtime", err)
		return nil, fmt.Errorf("configuration error: %w", err)
	}
	app.current.Store(rt)
	rt.syncer.Start(context.Background())
	logConfigLoaded("jsonData.profile", profile)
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
	handler.SetScanStatusProvider(func(ctx context.Context) (*dto.ScanStatus, error) {
		scans, err := client.ListScanStatus(ctx, profile.KubescapeNamespace)
		if err != nil {
			return nil, err
		}
		return convertScanStatus(scans), nil
	})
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

func sanitizedText(raw string, max int) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	out, _ := domain.SanitizeText(raw, max)
	return out
}

func optionalSanitizedText(raw string, max int) *string {
	out := sanitizedText(raw, max)
	if out == "" {
		return nil
	}
	return &out
}

func scanTimeString(t *metav1.Time) *string {
	if t == nil || t.IsZero() {
		return nil
	}
	value := t.UTC().Format(time.RFC3339Nano)
	return &value
}

func scanTypeFor(name string) string {
	lower := strings.ToLower(name)
	switch {
	case strings.Contains(lower, "kubevuln"), strings.Contains(lower, "vuln"):
		return "vulnerability"
	case strings.Contains(lower, "kubescape"), strings.Contains(lower, "posture"), strings.Contains(lower, "configuration"):
		return "posture"
	default:
		return "other"
	}
}

func jobDurationSeconds(start, completion *metav1.Time) *int {
	if start == nil || completion == nil || start.IsZero() || completion.IsZero() {
		return nil
	}
	seconds := int(completion.Sub(start.Time).Seconds())
	if seconds < 0 {
		seconds = 0
	}
	return &seconds
}

func jobResult(job kubescape.ScanJob) (status string, reason *string, message *string) {
	status = "pending"
	var failReason, failMessage string
	var completeReason, completeMessage string
	complete := false
	failed := false
	for _, condition := range job.Conditions {
		if !strings.EqualFold(condition.Status, "True") {
			continue
		}
		switch condition.Type {
		case "Failed":
			failed = true
			failReason = condition.Reason
			failMessage = condition.Message
		case "Complete", "SuccessCriteriaMet":
			complete = true
			if condition.Type == "Complete" || completeReason == "" {
				completeReason = condition.Reason
				completeMessage = condition.Message
			}
		}
	}
	switch {
	case failed:
		status = "failed"
		reason = optionalSanitizedText(failReason, 120)
		message = optionalSanitizedText(failMessage, 320)
	case complete || job.Succeeded > 0:
		status = "complete"
		reason = optionalSanitizedText(completeReason, 120)
		message = optionalSanitizedText(completeMessage, 320)
	case job.Failed > 0 && job.Active == 0:
		status = "failed"
	case job.Active > 0 || job.StartTime != nil:
		status = "running"
	}
	return status, reason, message
}

func scanJobSortTime(job kubescape.ScanJob) time.Time {
	for _, candidate := range []*metav1.Time{job.CompletionTime, job.StartTime, job.CreatedAt} {
		if candidate != nil && !candidate.IsZero() {
			return candidate.Time
		}
	}
	return time.Time{}
}

func convertScanStatus(raw *kubescape.ScanStatus) *dto.ScanStatus {
	out := &dto.ScanStatus{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano),
		CronJobs:    []dto.ScanCronJob{},
		Jobs:        []dto.ScanJob{},
	}
	if raw == nil {
		return out
	}
	out.Namespace = sanitizedText(raw.Namespace, 253)
	out.CronJobs = make([]dto.ScanCronJob, 0, len(raw.CronJobs))
	out.Jobs = make([]dto.ScanJob, 0, len(raw.Jobs))
	// Newest first so latest results are immediately visible.
	jobs := append([]kubescape.ScanJob(nil), raw.Jobs...)
	sort.SliceStable(jobs, func(i, j int) bool {
		return scanJobSortTime(jobs[i]).After(scanJobSortTime(jobs[j]))
	})
	type latest struct {
		name    string
		status  string
		reason  *string
		message *string
		at      *string
	}
	latestByCronJob := map[string]latest{}
	for _, job := range jobs {
		owner := job.CronJobName
		if owner == "" {
			owner = job.AppLabel
		}
		scanType := scanTypeFor(owner)
		if scanType == "other" {
			scanType = scanTypeFor(job.Name)
		}
		status, reason, message := jobResult(job)
		dtoJob := dto.ScanJob{
			Name:            sanitizedText(job.Name, 253),
			Namespace:       sanitizedText(job.Namespace, 253),
			ScanType:        scanType,
			Status:          status,
			Reason:          reason,
			Message:         message,
			CreatedAt:       scanTimeString(job.CreatedAt),
			StartTime:       scanTimeString(job.StartTime),
			CompletionTime:  scanTimeString(job.CompletionTime),
			DurationSeconds: jobDurationSeconds(job.StartTime, job.CompletionTime),
			Active:          job.Active,
			Succeeded:       job.Succeeded,
			Failed:          job.Failed,
		}
		if owner != "" {
			sanitizedOwner := sanitizedText(owner, 253)
			dtoJob.CronJobName = &sanitizedOwner
			if _, exists := latestByCronJob[sanitizedOwner]; !exists {
				at := dtoJob.CompletionTime
				if at == nil {
					at = dtoJob.StartTime
				}
				if at == nil {
					at = dtoJob.CreatedAt
				}
				latestByCronJob[sanitizedOwner] = latest{
					name: dtoJob.Name, status: status, reason: reason, message: message, at: at,
				}
			}
		}
		out.Jobs = append(out.Jobs, dtoJob)
	}
	for _, cronJob := range raw.CronJobs {
		name := sanitizedText(cronJob.Name, 253)
		item := dto.ScanCronJob{
			Name:               name,
			Namespace:          sanitizedText(cronJob.Namespace, 253),
			ScanType:           scanTypeFor(name),
			Schedule:           sanitizedText(cronJob.Schedule, 120),
			TimeZone:           optionalSanitizedText(cronJob.TimeZone, 120),
			Suspend:            cronJob.Suspend,
			Active:             cronJob.Active,
			LastScheduleTime:   scanTimeString(cronJob.LastScheduleTime),
			LastSuccessfulTime: scanTimeString(cronJob.LastSuccessfulTime),
		}
		if entry, ok := latestByCronJob[name]; ok && entry.name != "" {
			entryName := entry.name
			entryStatus := entry.status
			item.LatestJobName = &entryName
			item.LatestJobStatus = &entryStatus
			item.LatestJobReason = entry.reason
			item.LatestJobMessage = entry.message
			item.LatestJobTime = entry.at
		}
		out.CronJobs = append(out.CronJobs, item)
	}
	sort.SliceStable(out.CronJobs, func(i, j int) bool { return out.CronJobs[i].Name < out.CronJobs[j].Name })
	return out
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
		closed := a.closed
		a.mu.Unlock()
		msg := "Configuration is invalid or unavailable."
		if closed {
			msg = "The plugin is disposed."
		}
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
	rt := a.current.Swap(nil)
	a.mu.Unlock()
	a.disposeRuntime(rt)
}
