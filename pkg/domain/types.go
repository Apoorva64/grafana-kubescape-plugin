// Package domain owns identities, evidence models, normalization and scoring.
// It has no Kubernetes or Grafana dependencies.
package domain

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strings"
	"time"
)

// Severity is the six-value severity vocabulary.
type Severity string

const (
	SeverityCritical   Severity = "Critical"
	SeverityHigh       Severity = "High"
	SeverityMedium     Severity = "Medium"
	SeverityLow        Severity = "Low"
	SeverityNegligible Severity = "Negligible"
	SeverityUnknown    Severity = "Unknown"
)

var SeverityOrder = []Severity{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityNegligible, SeverityUnknown}

// Rank returns a higher-is-more-severe rank. Unknown is always lowest.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 6
	case SeverityHigh:
		return 5
	case SeverityMedium:
		return 4
	case SeverityLow:
		return 3
	case SeverityNegligible:
		return 2
	case SeverityUnknown:
		return 1
	default:
		return 0
	}
}

func NormalizeSeverity(raw string) Severity {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "critical":
		return SeverityCritical
	case "high":
		return SeverityHigh
	case "medium", "moderate":
		return SeverityMedium
	case "low":
		return SeverityLow
	case "negligible":
		return SeverityNegligible
	default:
		return SeverityUnknown
	}
}

// Outcome is the per-observation coverage classification.
type Outcome string

const (
	OutcomeAnalyzed    Outcome = "analyzed"
	OutcomePending     Outcome = "pending"
	OutcomeUnsupported Outcome = "unsupported"
	OutcomeFailed      Outcome = "failed"
	OutcomeUnresolved  Outcome = "unresolved"
)

// EvaluationResult is the raw evaluation outcome.
type EvaluationResult string

const (
	EvaluationPassed   EvaluationResult = "passed"
	EvaluationFailed   EvaluationResult = "failed"
	EvaluationSkipped  EvaluationResult = "skipped"
	EvaluationExcepted EvaluationResult = "excepted"
	EvaluationOther    EvaluationResult = "other"
)

// Result is the derived aggregate result.
type Result string

const (
	ResultPassed        Result = "passed"
	ResultFailed        Result = "failed"
	ResultSkipped       Result = "skipped"
	ResultExcepted      Result = "excepted"
	ResultIndeterminate Result = "indeterminate"
	ResultNoData        Result = "no_data"
)

type EvidenceState string

const (
	EvidencePending     EvidenceState = "pending"
	EvidenceUnavailable EvidenceState = "unavailable"
	EvidenceWithheld    EvidenceState = "withheld"
	EvidenceDisabled    EvidenceState = "disabled"
	EvidenceReady       EvidenceState = "ready"
)

type DomainState string

const (
	StateInitializing DomainState = "initializing"
	StateReady        DomainState = "ready"
	StatePartial      DomainState = "partial"
	StateEmpty        DomainState = "empty"
	StateStale        DomainState = "stale"
	StateUnavailable  DomainState = "unavailable"
	StateBlocked      DomainState = "blocked"
)

var (
	idPattern     = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._~-]*$`)
	cvePattern    = regexp.MustCompile(`(?i)^CVE-\d{4}-\d{4,}$`)
	digestPattern = regexp.MustCompile(`^([a-z0-9]+(?:[.+_-][a-z0-9]+)*):([a-fA-F0-9]{16,})$`)
)

func ValidID(s string) bool {
	return len(s) > 0 && len(s) <= 256 && idPattern.MatchString(s)
}

// OpaqueID derives a deterministic path-safe opaque ID from a typed canonical key.
func OpaqueID(prefix, key string) string {
	sum := sha256.Sum256([]byte(key))
	return prefix + base64.RawURLEncoding.EncodeToString(sum[:18])
}

func ContentToken(prefix string, parts ...string) string {
	h := sha256.New()
	for _, p := range parts {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return prefix + base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:24])
}

func shortHash(key string) string {
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:16])
}

func TimePtr(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	utc := t.UTC()
	return &utc
}

func FormatTimePtr(t *time.Time) *string {
	if t == nil || t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339Nano)
	return &s
}

// Target is the canonical identity of a workload or compliance resource.
type Target struct {
	ID            string
	ClusterID     string
	APIGroup      string
	Kind          string
	Namespace     string
	Name          string
	APIVersion    string
	UID           string
	ClusterScoped bool
}

func (t Target) Key() string {
	ns := t.Namespace
	if t.ClusterScoped || ns == "" {
		ns = ""
	}
	key := strings.Join([]string{"target", t.ClusterID, t.APIGroup, t.Kind, ns, t.Name}, "|")
	if t.UID != "" {
		key += "|uid=" + t.UID
	}
	return key
}

func (t Target) WorkloadID() string { return OpaqueID("wl_", t.Key()) }
func (t Target) ResourceID() string { return OpaqueID("res_", t.Key()) }
func (t Target) NamespaceID() string {
	return OpaqueID("ns_", strings.Join([]string{"namespace", t.ClusterID, t.Namespace}, "|"))
}

// Reference is a validated producer reference to an image report.
type Reference struct {
	Kind      string
	Namespace string
	Name      string
}

func (r Reference) Empty() bool {
	return strings.TrimSpace(r.Name) == "" && strings.TrimSpace(r.Kind) == "" && strings.TrimSpace(r.Namespace) == ""
}

func ValidReportReferenceKind(kind string) (string, bool) {
	k := strings.TrimSpace(kind)
	if k == "" {
		// Empty kind may accompany an empty or partially populated reference only;
		// callers treat a named reference with an unknown kind as unusable.
		return "", false
	}
	// Accept the known singular kind or plural resource form, optionally group-qualified.
	if i := strings.Index(k, "."); i > 0 {
		k = k[:i]
	}
	switch strings.ToLower(k) {
	case "vulnerabilitymanifest", "vulnerabilitymanifests":
		return "vulnerabilitymanifests", true
	default:
		return "", false
	}
}

type CvssEvidence struct {
	BaseScore float64
	Version   string
	Vector    string
	Source    string
}

type Cvss struct {
	BaseScore float64
	Version   string
	Vector    string
	Source    string
}

type PackageIdentity struct {
	ID               string
	CanonicalKey     string
	Name             string
	InstalledVersion string
	PackageType      string
	PURL             string
}

type TargetPointers struct {
	Namespace  *string
	APIGroup   *string
	APIVersion *string
}

func StrPtr(s string) *string {
	if s == "" {
		return nil
	}
	v := s
	return &v
}

func BoolPtr(b bool) *bool { v := b; return &v }

func FloatPtr(f float64) *float64 { v := f; return &v }

// NormalizeKind maps producer label variants such as "deployment" to canonical Kubernetes kinds.
func NormalizeKind(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	l := strings.ToLower(s)
	switch l {
	case "deployment":
		return "Deployment"
	case "replicaset":
		return "ReplicaSet"
	case "daemonset":
		return "DaemonSet"
	case "statefulset":
		return "StatefulSet"
	case "pod":
		return "Pod"
	case "cronjob":
		return "CronJob"
	case "job":
		return "Job"
	case "service":
		return "Service"
	case "serviceaccount":
		return "ServiceAccount"
	case "configmap":
		return "ConfigMap"
	case "secret":
		return "Secret"
	case "namespace":
		return "Namespace"
	case "node":
		return "Node"
	case "clusterrole":
		return "ClusterRole"
	case "clusterrolebinding":
		return "ClusterRoleBinding"
	case "role":
		return "Role"
	case "rolebinding":
		return "RoleBinding"
	case "networkpolicy":
		return "NetworkPolicy"
	case "ingress":
		return "Ingress"
	case "persistentvolume":
		return "PersistentVolume"
	case "persistentvolumeclaim":
		return "PersistentVolumeClaim"
	case "storageclass":
		return "StorageClass"
	case "endpoints":
		return "Endpoints"
	case "endpointslice":
		return "EndpointSlice"
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

var clusterScopedKinds = map[string]bool{
	"Namespace": true, "Node": true, "ClusterRole": true, "ClusterRoleBinding": true,
	"StorageClass": true, "CustomResourceDefinition": true, "PersistentVolume": true,
	"APIService": true, "Group": true, "User": true, "PriorityClass": true,
	"ValidatingWebhookConfiguration": true, "MutatingWebhookConfiguration": true,
	"ValidatingAdmissionPolicy": true, "ValidatingAdmissionPolicyBinding": true,
	"InvalidatingWebhookConfiguration": false, "IngressClass": true, "RuntimeClass": true,
	"CSIDriver": true, "CSINode": true, "VolumeAttachment": true,
	"ClusterRoleBindingList": false,
}

func IsClusterScopedKind(kind string) bool {
	return clusterScopedKinds[NormalizeKind(kind)]
}

// ParseDigest splits an image reference and validates the immutable digest.
func ParseDigest(imageID string) (repo, digest, digestType string, ok bool) {
	s := strings.TrimSpace(imageID)
	if s == "" {
		return "", "", "", false
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		repo = s[:i]
		digest = s[i+1:]
	} else if digestPattern.MatchString(s) {
		digest = s
	} else {
		// A reference with only a tag has no verified digest.
		return s, "", "", false
	}
	if len(digest) > 256 {
		return repo, "", "", false
	}
	m := digestPattern.FindStringSubmatch(digest)
	if m == nil {
		return repo, "", "", false
	}
	alg := strings.ToLower(m[1])
	hexPart := strings.ToLower(m[2])
	return repo, alg + ":" + hexPart, alg, true
}

var clusterIDPattern = regexp.MustCompile(`^[A-Za-z0-9._~-]+$`)

func ValidClusterID(s string) bool {
	return s != "" && len(s) <= 160 && clusterIDPattern.MatchString(s)
}
