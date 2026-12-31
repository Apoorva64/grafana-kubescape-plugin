package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/trace"

	"github.com/myorg/backend/pkg/api/dto"
	"github.com/myorg/backend/pkg/domain"
	"github.com/myorg/backend/pkg/kubescape"
	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/query"
	"github.com/myorg/backend/pkg/store"
	"github.com/myorg/backend/pkg/telemetry"
)

const (
	routeVulnSummary        = "vuln.summary"
	routeVulnRanking        = "vuln.ranking"
	routeVulnAdvisories     = "vuln.advisories"
	routeVulnAdvisory       = "vuln.advisory"
	routeVulnAdvisoryPkgs   = "vuln.advisory.packages"
	routeVulnPackage        = "vuln.package"
	routeVulnAdvisoryImages = "vuln.advisory.images"
	routeVulnAdvisoryWorks  = "vuln.advisory.workloads"
	routeVulnImages         = "vuln.images"
	routeVulnImage          = "vuln.image"
	routeVulnWorkloads      = "vuln.workloads"
	routeVulnWorkload       = "vuln.workload"
	routeVulnContainers     = "vuln.containers"
	routeVulnFindings       = "vuln.findings"
	routeVulnExposures      = "vuln.exposures"
	routeVulnNamespaces     = "vuln.namespaces"
	routeVulnDiagnostics    = "vuln.diagnostics"
	routeCompSummary        = "comp.summary"
	routeCompFrameworks     = "comp.frameworks"
	routeCompControls       = "comp.controls"
	routeCompControl        = "comp.control"
	routeCompResources      = "comp.resources"
	routeCompResource       = "comp.resource"
	routeCompEvaluations    = "comp.evaluations"
	routeCompEvidence       = "comp.evidence"
	routeFilters            = "filters"
	routeStatus             = "status"
	routeScans              = "scans"
	routeSyncGet            = "sync.get"
	routeSyncPost           = "sync.post"
)

// Identity is the trusted Grafana request identity supplied by the plugin.
type Identity struct {
	Namespace      string
	PluginID       string
	UserLogin      string
	UserRole       string
	HasUser        bool
	IsGrafanaAdmin bool
}

// AuditFields contains fixed, non-secret authorization diagnostics attached to
// protected audit events. Raw query parameters and payloads are never included.
type AuditFields struct {
	Role                         string
	PluginID                     string
	ContextNamespace             string
	ExpectedKubeContextNamespace string
	ExpectedPluginID             string
	DenialReason                 string
}

// IdentityProvider extracts trusted request context supplied by the SDK HTTP
// adapter. It never reads headers or query parameters for identity.
type IdentityProvider func(context.Context) Identity

// SyncController is the narrow command surface exposed to the operator routes.
type SyncController interface {
	TriggerSync() (accepted bool, coalesced bool, retryAfter int)
	ReplicaID() string
}

// Handler is the /v1 HTTP resource API.
type Handler struct {
	profile  *policy.Profile
	engine   *query.Engine
	store    *store.Manager
	sync     SyncController
	identity IdentityProvider
	audit    func(event, outcome string, fields AuditFields)
	scans    func(context.Context) (*dto.ScanStatus, error)

	querySem     chan struct{}
	waitMu       sync.Mutex
	waiters      int
	maxWaiters   int
	queryTimeout time.Duration
	maxTarget    int
	maxResponse  int64
	maxSyncBody  int64
}

func NewHandler(profile *policy.Profile, engine *query.Engine, mgr *store.Manager, sync SyncController, identity IdentityProvider) *Handler {
	h := &Handler{
		profile: profile, engine: engine, store: mgr, sync: sync, identity: identity,
		queryTimeout: 5 * time.Second,
		maxTarget:    8 << 10,
		maxResponse:  2 << 20,
		maxSyncBody:  1 << 10,
	}
	if profile != nil {
		lim := profile.Limits
		if lim.QueryConcurrency > 0 {
			h.querySem = make(chan struct{}, lim.QueryConcurrency)
		}
		if lim.QueryWaiters > 0 {
			h.maxWaiters = lim.QueryWaiters
		}
		if lim.QueryTimeoutSeconds > 0 {
			h.queryTimeout = time.Duration(lim.QueryTimeoutSeconds) * time.Second
		}
		if lim.MaxRequestTargetBytes > 0 {
			h.maxTarget = lim.MaxRequestTargetBytes
		}
		if lim.MaxResponseBytes > 0 {
			h.maxResponse = lim.MaxResponseBytes
		}
		if lim.MaxSyncBodyBytes > 0 {
			h.maxSyncBody = lim.MaxSyncBodyBytes
		}
	}
	if h.querySem == nil {
		h.querySem = make(chan struct{}, 16)
	}
	if h.maxWaiters == 0 {
		h.maxWaiters = 32
	}
	return h
}

// SetAudit sets a protected audit callback. It receives fixed event names,
// outcomes and safe identity diagnostics, never raw parameters or payloads.
func (h *Handler) SetAudit(fn func(event, outcome string, fields AuditFields)) { h.audit = fn }

// SetScanStatusProvider sets the bounded read-only batch/v1 scan status source.
func (h *Handler) SetScanStatusProvider(fn func(context.Context) (*dto.ScanStatus, error)) {
	h.scans = fn
}

func (h *Handler) auditEvent(event, outcome string, fields AuditFields) {
	if event == "authz_denied" {
		telemetry.SyncSafe(func() { telemetry.IncAuthzDenied("api", outcome) })
	}
	if h.audit != nil {
		h.audit(event, outcome, fields)
	}
}

func (h *Handler) auditFieldsFor(ident Identity) AuditFields {
	fields := AuditFields{
		Role:             ident.UserRole,
		PluginID:         ident.PluginID,
		ContextNamespace: ident.Namespace,
		ExpectedPluginID: policy.PluginID,
	}
	if h.profile != nil {
		fields.ExpectedKubeContextNamespace = h.profile.KubeContextNamespace
	}
	return fields
}

type countingResponseWriter struct {
	http.ResponseWriter
	bytes int
}

func (c *countingResponseWriter) Write(p []byte) (int, error) {
	n, err := c.ResponseWriter.Write(p)
	c.bytes += n
	return n, err
}

// tracingResponseWriter records the final HTTP status for the request span.
type tracingResponseWriter struct {
	http.ResponseWriter
	status int
}

func (w *tracingResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *tracingResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(p)
}

func markAuthzDenied(span trace.Span, reason string) {
	span.SetAttributes(
		attribute.String("kubescape.authz.result", "denied"),
		attribute.String("kubescape.authz.reason", reason),
	)
}

type route struct {
	method  string
	key     string
	pattern string
	segs    []string
	allowed map[string]bool
	operate bool
	hasID   bool
}

func keySet(keys ...string) map[string]bool {
	m := make(map[string]bool, len(keys))
	for _, k := range keys {
		m[k] = true
	}
	return m
}

var (
	baseQueryKeys  = []string{"namespace", "kind", "revision"}
	vulnFilterKeys = []string{"severity", "fixable", "inUse", "search", "imageId", "workloadId", "advisoryId", "packageId"}
	pageKeys       = []string{"limit", "offset", "sort", "order"}
)

var routes = buildRoutes()

func addRoute(method, key, pattern string, allowed []string, operate bool) route {
	segs := strings.Split(strings.TrimPrefix(pattern, "/"), "/")
	hasID := false
	for i, s := range segs {
		if s == "{id}" {
			hasID = true
			segs[i] = ""
		}
	}
	return route{method: method, key: key, pattern: pattern, segs: segs, allowed: keySet(allowed...), operate: operate, hasID: hasID}
}

func buildRoutes() []route {
	base := baseQueryKeys
	vf := append(append([]string{}, base...), vulnFilterKeys...)
	vfPage := append(append([]string{}, vf...), pageKeys...)
	noAdvisory := append(append([]string{}, base...), "severity", "fixable", "inUse", "search", "imageId", "workloadId", "packageId")
	noAdvisoryPage := append(append([]string{}, noAdvisory...), pageKeys...)
	noPackage := append(append([]string{}, base...), "severity", "fixable", "inUse", "search", "imageId", "workloadId", "advisoryId")
	noImage := append(append([]string{}, base...), "severity", "fixable", "inUse", "search", "workloadId", "advisoryId", "packageId")
	noWorkload := append(append([]string{}, base...), "severity", "fixable", "inUse", "search", "imageId", "advisoryId", "packageId")
	noWorkloadPage := append(append([]string{}, noWorkload...), pageKeys...)
	diag := append(append([]string{}, base...), "search", "status", "limit", "offset", "sort", "order")
	compBase := append(append([]string{}, base...), "framework")
	compTable := append(append([]string{}, compBase...), "search", "severity", "status", "limit", "offset", "sort", "order")
	compEvals := append(append([]string{}, compBase...), "controlId", "resourceId", "severity", "search", "status", "limit", "offset", "sort", "order")
	compPage := append(append([]string{}, base...), "limit", "offset", "sort", "order")
	filters := append(append([]string{}, base...), "domain", "field", "search", "limit", "offset", "sort", "order")
	return []route{
		addRoute(http.MethodGet, routeVulnSummary, "/v1/vulnerabilities/summary", vf, false),
		addRoute(http.MethodGet, routeVulnRanking, "/v1/vulnerabilities/ranking", append(append([]string{}, vf...), "groupBy", "limit", "offset"), false),
		addRoute(http.MethodGet, routeVulnAdvisories, "/v1/vulnerabilities/cves", vfPage, false),
		addRoute(http.MethodGet, routeVulnAdvisory, "/v1/vulnerabilities/cves/{id}", noAdvisory, false),
		addRoute(http.MethodGet, routeVulnAdvisoryPkgs, "/v1/vulnerabilities/cves/{id}/packages", noAdvisoryPage, false),
		addRoute(http.MethodGet, routeVulnAdvisoryImages, "/v1/vulnerabilities/cves/{id}/images", noAdvisoryPage, false),
		addRoute(http.MethodGet, routeVulnAdvisoryWorks, "/v1/vulnerabilities/cves/{id}/workloads", noAdvisoryPage, false),
		addRoute(http.MethodGet, routeVulnPackage, "/v1/vulnerabilities/packages/{id}", noPackage, false),
		addRoute(http.MethodGet, routeVulnImages, "/v1/vulnerabilities/images", vfPage, false),
		addRoute(http.MethodGet, routeVulnImage, "/v1/vulnerabilities/images/{id}", noImage, false),
		addRoute(http.MethodGet, routeVulnWorkloads, "/v1/vulnerabilities/workloads", vfPage, false),
		addRoute(http.MethodGet, routeVulnWorkload, "/v1/vulnerabilities/workloads/{id}", noWorkload, false),
		addRoute(http.MethodGet, routeVulnContainers, "/v1/vulnerabilities/workloads/{id}/containers", noWorkloadPage, false),
		addRoute(http.MethodGet, routeVulnFindings, "/v1/vulnerabilities/findings", vfPage, false),
		addRoute(http.MethodGet, routeVulnExposures, "/v1/vulnerabilities/exposures", vfPage, false),
		addRoute(http.MethodGet, routeVulnNamespaces, "/v1/vulnerabilities/namespaces", vfPage, false),
		addRoute(http.MethodGet, routeVulnDiagnostics, "/v1/vulnerabilities/diagnostics", diag, false),
		addRoute(http.MethodGet, routeCompSummary, "/v1/compliance/summary", compBase, false),
		addRoute(http.MethodGet, routeCompFrameworks, "/v1/compliance/frameworks", compPage, false),
		addRoute(http.MethodGet, routeCompControls, "/v1/compliance/controls", compTable, false),
		addRoute(http.MethodGet, routeCompControl, "/v1/compliance/controls/{id}", compBase, false),
		addRoute(http.MethodGet, routeCompResources, "/v1/compliance/resources", compTable, false),
		addRoute(http.MethodGet, routeCompResource, "/v1/compliance/resources/{id}", compBase, false),
		addRoute(http.MethodGet, routeCompEvaluations, "/v1/compliance/evaluations", compEvals, false),
		addRoute(http.MethodGet, routeCompEvidence, "/v1/compliance/evaluations/{id}/evidence", append(append([]string{}, compBase...), "limit", "offset", "sort", "order"), false),
		addRoute(http.MethodGet, routeFilters, "/v1/filters", filters, false),
		addRoute(http.MethodGet, routeStatus, "/v1/status", nil, true),
		addRoute(http.MethodGet, routeScans, "/v1/scans", nil, true),
		addRoute(http.MethodGet, routeSyncGet, "/v1/sync", nil, true),
		addRoute(http.MethodPost, routeSyncPost, "/v1/sync", nil, true),
	}
}

func splitPath(escaped string) ([]string, bool) {
	if escaped == "" || escaped[0] != '/' {
		return nil, false
	}
	raw := strings.Split(escaped[1:], "/")
	out := make([]string, 0, len(raw))
	for _, seg := range raw {
		if seg == "" {
			return nil, false
		}
		dec, err := url.PathUnescape(seg)
		if err != nil || dec == "" || strings.ContainsAny(dec, "/\\") {
			return nil, false
		}
		out = append(out, dec)
	}
	return out, true
}

func matchRoute(r route, segs []string) (string, bool) {
	if len(r.segs) != len(segs) {
		return "", false
	}
	id := ""
	for i, s := range r.segs {
		if s == "" {
			if id != "" {
				return "", false
			}
			id = segs[i]
		} else if s != segs[i] {
			return "", false
		}
	}
	if r.hasID && id == "" {
		return "", false
	}
	return id, true
}

func newRequestID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "req-" + hex.EncodeToString(b[:])
	}
	return "req-local"
}

func (h *Handler) writeJSON(w http.ResponseWriter, status int, payload any, requestID string) {
	raw, err := json.Marshal(payload)
	if err != nil {
		h.writeError(w, http.StatusInternalServerError, "internal_error", "An internal error occurred.", requestID, 0)
		return
	}
	if int64(len(raw)) > h.maxResponse {
		h.writeError(w, http.StatusUnprocessableEntity, "response_too_large", "The response is too large. Reduce the page size or narrow the request.", requestID, 0)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func (h *Handler) writeError(w http.ResponseWriter, status int, code, message, requestID string, retryAfter int) {
	if retryAfter > 0 {
		w.Header().Set("Retry-After", itoa(retryAfter))
	}
	raw, _ := json.Marshal(dto.ErrorResponse{Error: dto.ErrorDetail{Code: code, Message: message, RequestID: requestID}})
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(raw)
}

func itoa(v int) string {
	if v <= 0 {
		return "1"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

func (h *Handler) writeQueryError(w http.ResponseWriter, err *query.Error, requestID string) {
	if err == nil {
		err = query.ErrSyncUnavailable()
	}
	h.writeError(w, err.Status, err.Code, err.Message, requestID, err.RetryAfter)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	requestID := newRequestID()
	tracingCtx := context.Background()
	method := ""
	if r != nil {
		tracingCtx = r.Context()
		method = r.Method
	}
	ctx, span := telemetry.StartSpan(tracingCtx, "kubescape.api.request",
		attribute.String("http.request.method", method),
	)
	sw := &tracingResponseWriter{ResponseWriter: w}
	w = sw
	defer func() {
		if sw.status > 0 {
			span.SetAttributes(attribute.Int("http.response.status_code", sw.status))
		}
		telemetry.EndSpan(span, "")
	}()
	if r != nil {
		r = r.WithContext(ctx)
	}
	if r == nil || r.URL == nil {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "Invalid request URI.", requestID, 0)
		return
	}
	target := r.URL.RequestURI()
	if r.RequestURI != "" {
		target = r.RequestURI
	}
	if len(target) > h.maxTarget {
		h.writeError(w, http.StatusRequestURITooLong, "uri_too_long", "The request URI exceeds the configured limit.", requestID, 0)
		return
	}
	segs, ok := splitPath(r.URL.EscapedPath())
	if !ok {
		h.writeError(w, http.StatusNotFound, "not_found", "The requested resource was not found.", requestID, 0)
		return
	}
	var matched []route
	var pathID string
	for _, rt := range routes {
		if id, ok := matchRoute(rt, segs); ok {
			if rt.hasID {
				pathID = id
			}
			matched = append(matched, rt)
		}
	}
	if len(matched) == 0 {
		h.writeError(w, http.StatusNotFound, "not_found", "The requested resource was not found.", requestID, 0)
		return
	}
	var rt *route
	allow := []string{}
	for i := range matched {
		allow = append(allow, matched[i].method)
		if matched[i].method == r.Method {
			rt = &matched[i]
		}
	}
	if rt == nil {
		sort.Strings(allow)
		w.Header().Set("Allow", strings.Join(allow, ", "))
		h.writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", "The request method is not allowed for this resource.", requestID, 0)
		return
	}
	span.SetAttributes(
		attribute.String("kubescape.route", rt.key),
		attribute.String("kubescape.domain", routeGroup(rt.key)),
		attribute.Bool("kubescape.operate", rt.operate),
	)
	if r.Method == http.MethodGet && (r.ContentLength > 0 || r.Body != nil && r.ContentLength != 0) && r.ContentLength > 0 {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "GET requests must not include a body.", requestID, 0)
		return
	}
	// Authenticate against the trusted deployment profile.
	var ident Identity
	if h.identity != nil {
		ident = h.identity(r.Context())
	}
	if !ident.HasUser {
		fields := h.auditFieldsFor(ident)
		fields.DenialReason = "unauthenticated"
		markAuthzDenied(span, fields.DenialReason)
		h.auditEvent("authz_denied", "unauthenticated", fields)
		h.writeError(w, http.StatusUnauthorized, "unauthenticated", "Authentication is required.", requestID, 0)
		return
	}
	if h.profile == nil || ident.PluginID != policy.PluginID || ident.Namespace == "" || ident.Namespace != h.profile.KubeContextNamespace {
		fields := h.auditFieldsFor(ident)
		fields.DenialReason = "context_mismatch"
		markAuthzDenied(span, fields.DenialReason)
		h.auditEvent("authz_denied", "context_mismatch", fields)
		h.writeError(w, http.StatusForbidden, "forbidden", "You do not have access to this resource.", requestID, 0)
		return
	}
	values, parseErr := url.ParseQuery(r.URL.RawQuery)
	if parseErr != nil {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "Malformed query string.", requestID, 0)
		return
	}
	p, perr := query.ParseValues(values, rt.allowed)
	if perr != nil {
		h.writeQueryError(w, perr, requestID)
		return
	}
	if rt.hasID && !domain.ValidID(pathID) {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "Invalid path identifier.", requestID, 0)
		return
	}
	scope, serr := h.profile.ResolveScope(ident.UserRole, p.Namespaces, rt.operate)
	if serr != nil {
		fields := h.auditFieldsFor(ident)
		fields.DenialReason = h.profile.ScopeDenialReason(ident.UserRole, p.Namespaces, rt.operate)
		markAuthzDenied(span, fields.DenialReason)
		h.auditEvent("authz_denied", "scope", fields)
		h.writeError(w, http.StatusForbidden, "forbidden", "You do not have access to this resource.", requestID, 0)
		return
	}
	if rt.operate && (!scope.Operate || !scope.Unrestricted) {
		fields := h.auditFieldsFor(ident)
		fields.Role = scope.Role
		fields.DenialReason = "operate_or_unrestricted_not_granted"
		markAuthzDenied(span, fields.DenialReason)
		h.auditEvent("authz_denied", "operate", fields)
		h.writeError(w, http.StatusForbidden, "forbidden", "You do not have access to this resource.", requestID, 0)
		return
	}
	span.SetAttributes(attribute.String("kubescape.authz.result", "allowed"))
	switch rt.key {
	case routeStatus:
		h.handleStatus(w, r, requestID)
		return
	case routeScans:
		h.handleScans(w, r, requestID)
		return
	case routeSyncGet:
		h.handleSyncGet(w, r, requestID)
		return
	case routeSyncPost:
		h.handleSyncPost(w, r, requestID, scope)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), h.queryTimeout)
	defer cancel()
	if err := h.acquireQuery(ctx); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			h.writeError(w, http.StatusGatewayTimeout, "query_timeout", "The query exceeded its time budget.", requestID, 0)
		} else {
			h.writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many requests. Retry later.", requestID, 1)
		}
		return
	}
	defer h.releaseQuery()
	qctx, qspan := telemetry.StartSpan(ctx, "kubescape.query",
		attribute.String("kubescape.route", rt.key),
		attribute.String("kubescape.domain", routeGroup(rt.key)),
		attribute.Bool("kubescape.scope.unrestricted", scope.Unrestricted),
		attribute.Int("kubescape.scope.namespaces", len(scope.Namespaces)),
	)
	p = p.WithContext(qctx)
	started := time.Now()
	cw := &countingResponseWriter{ResponseWriter: w}
	resp, qerr := h.dispatch(rt.key, scope, p, pathID)
	if qerr != nil {
		qspan.SetAttributes(
			attribute.String("kubescape.query.result", qerr.Code),
			attribute.Int("http.response.status_code", qerr.Status),
		)
		telemetry.EndSpan(qspan, qerr.Code)
		if qerr.Code == "forbidden" {
			fields := h.auditFieldsFor(ident)
			fields.Role = scope.Role
			fields.DenialReason = "query_forbidden"
			markAuthzDenied(span, fields.DenialReason)
			h.auditEvent("authz_denied", "query", fields)
		}
		if qerr.Status >= 500 {
			fields := h.auditFieldsFor(ident)
			fields.Role = scope.Role
			fields.DenialReason = qerr.Code
			h.auditEvent("query_error", qerr.Code, fields)
		}
		reason := qerr.Code
		telemetry.SyncSafe(func() {
			telemetry.ObserveQuery(rt.key, started, 0, reason)
			if reason == "revision_changed" {
				telemetry.IncRevisionConflict(routeDomain(rt.key))
			}
		})
		h.writeQueryError(w, qerr, requestID)
		return
	}
	if ctx.Err() != nil {
		qspan.SetAttributes(
			attribute.String("kubescape.query.result", "query_timeout"),
			attribute.Int("http.response.status_code", http.StatusGatewayTimeout),
		)
		telemetry.EndSpan(qspan, "query_timeout")
		telemetry.SyncSafe(func() { telemetry.ObserveQuery(rt.key, started, 0, "query_timeout") })
		h.writeError(w, http.StatusGatewayTimeout, "query_timeout", "The query exceeded its time budget.", requestID, 0)
		return
	}
	h.writeJSON(cw, http.StatusOK, resp, requestID)
	qspan.SetAttributes(
		attribute.String("kubescape.query.result", "ok"),
		attribute.Int("http.response.bytes", cw.bytes),
	)
	telemetry.EndSpan(qspan, "")
	telemetry.SyncSafe(func() { telemetry.ObserveQuery(rt.key, started, cw.bytes, "") })
}

func routeDomain(key string) string {
	if strings.HasPrefix(key, "comp.") || key == "filters" {
		if strings.HasPrefix(key, "comp.") {
			return "compliance"
		}
	}
	if strings.HasPrefix(key, "vuln.") {
		return "vulnerabilities"
	}
	return "unknown"
}

func routeGroup(key string) string {
	switch {
	case strings.HasPrefix(key, "vuln."):
		return "vulnerabilities"
	case strings.HasPrefix(key, "comp."):
		return "compliance"
	case key == routeFilters:
		return "filters"
	case key == routeStatus:
		return "status"
	case key == routeScans:
		return "scans"
	case strings.HasPrefix(key, "sync."):
		return "sync"
	default:
		return "other"
	}
}

func (h *Handler) acquireQuery(ctx context.Context) error {
	if len(h.querySem) < cap(h.querySem) {
		select {
		case h.querySem <- struct{}{}:
			return nil
		default:
		}
	}
	h.waitMu.Lock()
	if h.waiters >= h.maxWaiters {
		h.waitMu.Unlock()
		return errors.New("waiters_exceeded")
	}
	h.waiters++
	h.waitMu.Unlock()
	defer func() {
		h.waitMu.Lock()
		h.waiters--
		h.waitMu.Unlock()
	}()
	select {
	case h.querySem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (h *Handler) releaseQuery() {
	select {
	case <-h.querySem:
	default:
	}
}

func (h *Handler) dispatch(key string, scope *policy.Scope, p *query.Params, id string) (any, *query.Error) {
	switch key {
	case routeVulnSummary:
		return h.engine.VulnerabilitySummary(scope, p)
	case routeVulnRanking:
		return h.engine.VulnerabilityRanking(scope, p)
	case routeVulnAdvisories:
		return h.engine.VulnerabilityAdvisories(scope, p)
	case routeVulnAdvisory:
		return h.engine.VulnerabilityAdvisoryDetail(scope, p, id)
	case routeVulnAdvisoryPkgs:
		return h.engine.VulnerabilityAdvisoryPackages(scope, p, id)
	case routeVulnAdvisoryImages:
		return h.engine.VulnerabilityAdvisoryImages(scope, p, id)
	case routeVulnAdvisoryWorks:
		return h.engine.VulnerabilityAdvisoryWorkloads(scope, p, id)
	case routeVulnPackage:
		return h.engine.VulnerabilityPackageDetail(scope, p, id)
	case routeVulnImages:
		return h.engine.VulnerabilityImages(scope, p)
	case routeVulnImage:
		return h.engine.VulnerabilityImageDetail(scope, p, id)
	case routeVulnWorkloads:
		return h.engine.VulnerabilityWorkloads(scope, p)
	case routeVulnWorkload:
		return h.engine.VulnerabilityWorkloadDetail(scope, p, id)
	case routeVulnContainers:
		return h.engine.VulnerabilityWorkloadContainers(scope, p, id)
	case routeVulnFindings:
		return h.engine.VulnerabilityFindings(scope, p)
	case routeVulnExposures:
		return h.engine.VulnerabilityExposures(scope, p)
	case routeVulnNamespaces:
		return h.engine.VulnerabilityNamespaces(scope, p)
	case routeVulnDiagnostics:
		return h.engine.VulnerabilityDiagnostics(scope, p)
	case routeCompSummary:
		return h.engine.ComplianceSummary(scope, p)
	case routeCompFrameworks:
		return h.engine.ComplianceFrameworks(scope, p)
	case routeCompControls:
		return h.engine.ComplianceControls(scope, p)
	case routeCompControl:
		return h.engine.ComplianceControlDetail(scope, p, id)
	case routeCompResources:
		return h.engine.ComplianceResources(scope, p)
	case routeCompResource:
		return h.engine.ComplianceResourceDetail(scope, p, id)
	case routeCompEvaluations:
		return h.engine.ComplianceEvaluations(scope, p)
	case routeCompEvidence:
		return h.engine.ComplianceEvidence(scope, p, id)
	case routeFilters:
		return h.engine.Filters(scope, p)
	default:
		return nil, query.ErrNotFound()
	}
}

func timeString(t *time.Time) *string {
	if t == nil || t.IsZero() {
		return nil
	}
	v := t.UTC().Format(time.RFC3339Nano)
	return &v
}

func convertWarnings(in []store.Warning) []dto.Warning {
	out := make([]dto.Warning, 0, len(in))
	for _, w := range in {
		if len(out) >= 20 {
			break
		}
		code, _ := domain.SanitizeText(w.Code, 80)
		msg, _ := domain.SanitizeText(w.Message, 320)
		if code == "" || msg == "" {
			continue
		}
		var cnt *int
		if w.Count != nil {
			v := *w.Count
			cnt = &v
		}
		out = append(out, dto.Warning{Code: code, Message: msg, Count: cnt})
	}
	if out == nil {
		out = []dto.Warning{}
	}
	return out
}

func convertSources(ops *store.Ops) []dto.SourceStatus {
	out := make([]dto.SourceStatus, 0, len(ops.Sources))
	for _, s := range ops.Sources {
		var errCode *string
		if s.ErrorCode != nil {
			v := *s.ErrorCode
			errCode = &v
		}
		out = append(out, dto.SourceStatus{
			Resource: s.Resource, Available: s.Available, Required: s.Required,
			VersionMode: s.VersionMode, LastInventoryAt: timeString(s.LastInventoryAt),
			Pending: s.Pending, ErrorCode: errCode,
		})
	}
	if out == nil {
		out = []dto.SourceStatus{}
	}
	return out
}

func convertProgress(progress store.SyncProgress) dto.SyncProgress {
	return dto.SyncProgress{
		Active:    progress.Active,
		Phase:     progress.Phase,
		Completed: progress.Completed,
		Total:     progress.Total,
		Percent:   progress.Percent,
	}
}

func convertDomains(ops *store.Ops) []dto.SyncDomain {
	keys := make([]string, 0, len(ops.Domains))
	for k := range ops.Domains {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		order := func(k string) int {
			switch k {
			case dto.DomainVulnerabilities:
				return 0
			case dto.DomainCompliance:
				return 1
			default:
				return 2
			}
		}
		if order(keys[i]) != order(keys[j]) {
			return order(keys[i]) < order(keys[j])
		}
		return keys[i] < keys[j]
	})
	out := make([]dto.SyncDomain, 0, len(keys))
	for _, k := range keys {
		d := ops.Domains[k]
		out = append(out, dto.SyncDomain{
			Domain: k, State: d.State, LastSyncAt: timeString(d.LastSyncAt),
			LastSyncAttemptAt: timeString(d.LastSyncAttemptAt), Refreshing: d.Refreshing,
			Pending: d.Pending, IntervalSeconds: d.IntervalSeconds,
			Warnings: convertWarnings(d.Warnings),
		})
	}
	if out == nil {
		out = []dto.SyncDomain{}
	}
	return out
}

func (h *Handler) handleStatus(w http.ResponseWriter, r *http.Request, requestID string) {
	ops := h.store.Ops()
	if ops == nil {
		h.writeQueryError(w, query.ErrInitializing(), requestID)
		return
	}
	clusterName := ops.ClusterName
	if clusterName == "" && h.profile != nil {
		clusterName = h.profile.ClusterID
	}
	status := dto.Status{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano),
		ReplicaID:   ops.ReplicaID, ProfileID: ops.ProfileID, ClusterName: clusterName,
		ConnectionMode: ops.ConnectionMode, OperatorNamespace: ops.OperatorNamespace,
		KubernetesVersion: copyString(ops.KubernetesVersion), Reachable: copyBool(ops.Reachable),
		CheckedAt: timeString(ops.CheckedAt), Sources: convertSources(ops),
		Domains: convertDomains(ops), Progress: convertProgress(ops.Progress),
	}
	h.writeJSON(w, http.StatusOK, status, requestID)
}

func (h *Handler) handleScans(w http.ResponseWriter, r *http.Request, requestID string) {
	if h.scans == nil {
		h.writeError(w, http.StatusServiceUnavailable, "sync_unavailable", "Scan status is unavailable.", requestID, 5)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	scans, err := h.scans(ctx)
	if err != nil {
		if kubescape.IsForbidden(err) || kubescape.IsNotFound(err) {
			h.writeQueryError(w, query.ErrSourceAccessDenied(), requestID)
			return
		}
		h.writeError(w, http.StatusServiceUnavailable, "sync_unavailable", "Scan status is temporarily unavailable.", requestID, 5)
		return
	}
	if scans == nil {
		h.writeError(w, http.StatusServiceUnavailable, "sync_unavailable", "Scan status is temporarily unavailable.", requestID, 5)
		return
	}
	h.writeJSON(w, http.StatusOK, scans, requestID)
}

func (h *Handler) handleSyncGet(w http.ResponseWriter, r *http.Request, requestID string) {
	ops := h.store.Ops()
	if ops == nil {
		h.writeQueryError(w, query.ErrInitializing(), requestID)
		return
	}
	var orphan, unattributed *int
	if ops.OrphanedReports != nil {
		v := *ops.OrphanedReports
		orphan = &v
	}
	if ops.UnattributedRecords != nil {
		v := *ops.UnattributedRecords
		unattributed = &v
	}
	status := dto.SyncStatus{
		GeneratedAt: time.Now().UTC().Format(time.RFC3339Nano),
		ReplicaID:   ops.ReplicaID, Domains: convertDomains(ops), Sources: convertSources(ops),
		OrphanedReports: orphan, UnattributedRecords: unattributed, Progress: convertProgress(ops.Progress),
	}
	h.writeJSON(w, http.StatusOK, status, requestID)
}

func copyString(p *string) *string {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func copyBool(p *bool) *bool {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

func (h *Handler) handleSyncPost(w http.ResponseWriter, r *http.Request, requestID string, scope *policy.Scope) {
	if h.sync == nil {
		h.writeQueryError(w, query.ErrSyncUnavailable(), requestID)
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, h.maxSyncBody+1))
	if err != nil {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "The request body could not be read.", requestID, 0)
		return
	}
	if int64(len(raw)) > h.maxSyncBody {
		h.writeError(w, http.StatusRequestEntityTooLarge, "request_too_large", "The request body exceeds the configured limit.", requestID, 0)
		return
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var obj map[string]json.RawMessage
	if err := dec.Decode(&obj); err != nil || obj == nil || len(obj) != 0 {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "The sync request body must be an empty JSON object.", requestID, 0)
		return
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		h.writeError(w, http.StatusBadRequest, "invalid_request", "The sync request body must be an empty JSON object.", requestID, 0)
		return
	}
	_, syncSpan := telemetry.StartSpan(r.Context(), "kubescape.sync.trigger")
	accepted, coalesced, retryAfter := h.sync.TriggerSync()
	syncSpan.SetAttributes(
		attribute.Bool("kubescape.sync.accepted", accepted),
		attribute.Bool("kubescape.sync.coalesced", coalesced),
	)
	if !accepted {
		telemetry.EndSpan(syncSpan, "rate_limited")
		h.auditEvent("sync", "rate_limited", AuditFields{Role: scope.Role, ExpectedKubeContextNamespace: h.profile.KubeContextNamespace, ExpectedPluginID: policy.PluginID})
		h.writeError(w, http.StatusTooManyRequests, "rate_limited", "Too many requests. Retry later.", requestID, retryAfter)
		return
	}
	telemetry.EndSpan(syncSpan, "")
	replica := ""
	if ops := h.store.Ops(); ops != nil {
		replica = ops.ReplicaID
	}
	if replica == "" && h.sync != nil {
		replica = h.sync.ReplicaID()
	}
	h.auditEvent("sync", "accepted", AuditFields{Role: scope.Role, ExpectedKubeContextNamespace: h.profile.KubeContextNamespace, ExpectedPluginID: policy.PluginID})
	h.writeJSON(w, http.StatusAccepted, dto.SyncAccepted{
		ReplicaID: replica, RequestID: requestID, Coalesced: coalesced, PollAfterSeconds: retryAfter,
	}, requestID)
}
