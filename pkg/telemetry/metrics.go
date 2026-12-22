// Package telemetry owns bounded-label Prometheus metrics for the plugin.
// It never accepts raw URLs, object names, users, CVE IDs or content.
package telemetry

import (
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

const prefix = "kubescape_plugin_"

var (
	SyncTotal = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "sync_total", Help: "Reconciliation passes by domain and result.",
	}, []string{"domain", "result"})
	SyncDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "sync_duration_seconds", Help: "Reconciliation pass duration by domain and result.",
	}, []string{"domain", "result"})
	SyncLastSuccess = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "sync_last_success_timestamp_seconds", Help: "Unix timestamp of the last completed required sync.",
	}, []string{"domain"})
	SyncObjects = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "sync_objects_total", Help: "Normalized source objects by resource and change class.",
	}, []string{"resource", "change"})
	SyncPending = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "sync_pending_objects", Help: "Pending source objects by resource and reason.",
	}, []string{"resource", "reason"})
	KubernetesRequests = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "kubernetes_requests_total", Help: "Upstream Kubernetes API requests.",
	}, []string{"resource", "verb", "status_class", "purpose"})
	KubernetesRequestDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "kubernetes_request_duration_seconds", Help: "Upstream Kubernetes API request duration.",
	}, []string{"resource", "verb"})
	KubernetesDecodedBytes = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "kubernetes_decoded_bytes_total", Help: "Bounded response bytes read from upstream.",
	}, []string{"resource", "verb"})
	LimiterWait = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "limiter_wait_seconds", Help: "Local token bucket wait duration.",
	}, []string{"resource"})
	KubernetesThrottled = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "kubernetes_throttled_total", Help: "Upstream 429 responses.",
	}, []string{"resource"})
	CacheEntries = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "cache_entries", Help: "Entries in the writer-owned object cache.",
	}, []string{"resource"})
	CacheLookups = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "cache_lookups_total", Help: "Object cache lookups by bounded outcome.",
	}, []string{"resource", "outcome"})
	SnapshotBuildDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "snapshot_build_duration_seconds", Help: "Snapshot build duration by domain.",
	}, []string{"domain"})
	SnapshotPublications = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "snapshot_publications_total", Help: "Published snapshots by domain.",
	}, []string{"domain"})
	SnapshotContentAge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "snapshot_content_age_seconds", Help: "Seconds since the last successful domain synchronization.",
	}, []string{"domain"})
	InventoryAge = promauto.NewGaugeVec(prometheus.GaugeOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "inventory_age_seconds", Help: "Seconds since the last successful source inventory.",
	}, []string{"resource"})
	QueryDuration = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "query_duration_seconds", Help: "Authorized query handler duration.",
	}, []string{"route_group"})
	QueryResponseBytes = promauto.NewHistogramVec(prometheus.HistogramOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "query_response_bytes", Help: "Serialized query response size.",
	}, []string{"route_group"})
	QueryErrors = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "query_errors_total", Help: "Query errors by route group and bounded reason.",
	}, []string{"route_group", "reason"})
	AuthzDenied = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "authz_denied_total", Help: "Authorization denials by route group and bounded reason.",
	}, []string{"route_group", "reason"})
	RejectedObjects = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "rejected_objects_total", Help: "Rejected source objects by resource and bounded reason.",
	}, []string{"resource", "reason"})
	RevisionConflicts = promauto.NewCounterVec(prometheus.CounterOpts{
		Namespace: "kubescape", Subsystem: "plugin", Name: "revision_conflicts_total", Help: "Revision conflicts by domain.",
	}, []string{"domain"})
)

// Bounded label helpers.

func ObserveSync(domain, result string, started time.Time) {
	SyncTotal.WithLabelValues(domain, result).Inc()
	SyncDuration.WithLabelValues(domain, result).Observe(time.Since(started).Seconds())
}

func MarkSyncSuccess(domain string, at time.Time) {
	SyncLastSuccess.WithLabelValues(domain).Set(float64(at.Unix()))
}

func AddObject(resource, change string) { SyncObjects.WithLabelValues(resource, change).Inc() }

func SetPending(resource, reason string, n int) {
	SyncPending.WithLabelValues(resource, reason).Set(float64(n))
}

func ObserveKubernetesRequest(resource, verb, purpose string, status int, started time.Time) {
	SyncSafe(func() {
		class := "2xx"
		switch {
		case status >= 500:
			class = "5xx"
		case status >= 400:
			class = "4xx"
		case status >= 300:
			class = "3xx"
		case status <= 0:
			class = "error"
		}
		KubernetesRequests.WithLabelValues(resource, verb, class, purpose).Inc()
		KubernetesRequestDuration.WithLabelValues(resource, verb).Observe(time.Since(started).Seconds())
	})
}

func AddDecodedBytes(resource, verb string, n int64) {
	if n > 0 {
		KubernetesDecodedBytes.WithLabelValues(resource, verb).Add(float64(n))
	}
}

func ObserveLimiterWait(resource string, d time.Duration) {
	if d > 0 {
		LimiterWait.WithLabelValues(resource).Observe(d.Seconds())
	}
}

func MarkThrottled(resource string) { KubernetesThrottled.WithLabelValues(resource).Inc() }

func ObserveQuery(routeGroup string, started time.Time, bytes int, errCode string) {
	QueryDuration.WithLabelValues(routeGroup).Observe(time.Since(started).Seconds())
	if bytes > 0 {
		QueryResponseBytes.WithLabelValues(routeGroup).Observe(float64(bytes))
	}
	if errCode != "" {
		QueryErrors.WithLabelValues(routeGroup, errCode).Inc()
	}
}

func IncAuthzDenied(routeGroup, reason string) { AuthzDenied.WithLabelValues(routeGroup, reason).Inc() }
func IncRejected(resource, reason string)      { RejectedObjects.WithLabelValues(resource, reason).Inc() }
func IncRevisionConflict(domain string)        { RevisionConflicts.WithLabelValues(domain).Inc() }

func ObserveSnapshot(domain string, started time.Time) {
	SnapshotBuildDuration.WithLabelValues(domain).Observe(time.Since(started).Seconds())
	SnapshotPublications.WithLabelValues(domain).Inc()
}

func SetContentAge(domain string, seconds float64) {
	SnapshotContentAge.WithLabelValues(domain).Set(seconds)
}

func SetInventoryAge(resource string, seconds float64) {
	InventoryAge.WithLabelValues(resource).Set(seconds)
}

func SetCacheEntries(resource string, n int) { CacheEntries.WithLabelValues(resource).Set(float64(n)) }
func AddCacheLookup(resource, outcome string) {
	CacheLookups.WithLabelValues(resource, outcome).Inc()
}

// SyncSafe prevents a telemetry failure from affecting ingestion.
func SyncSafe(fn func()) {
	defer func() { _ = recover() }()
	fn()
}

// IntLabel is retained for future fixed labels; it never accepts unbounded text.
func IntLabel(n int) string { return strconv.Itoa(n) }
