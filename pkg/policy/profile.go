// Package policy owns the deployment-owned trust profile and authorization scope.
package policy

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/myorg/backend/pkg/domain"
)

const (
	PluginID = "apoorva64-kubescape-app"

	ConnectionInCluster   = "in-cluster"
	ConnectionMounted     = "mounted-kubeconfig"
	ConnectionDevLocal    = "dev-local"
	EvidenceModeSanitized = "sanitized"
	EvidenceModeDisabled  = "disabled"
	ActionRead            = "read"
	ActionOperate         = "operate"
	// AllNamespaces is the explicit wildcard for namespaceCeiling/bindings.
	AllNamespaces = "*"
)

// Profile is the immutable operator-owned deployment profile.
type Profile struct {
	ProfileID            string `yaml:"profileId" json:"profileId"`
	ClusterID            string `yaml:"clusterId" json:"clusterId"`
	AppID                string `yaml:"appId" json:"appId"`
	KubeContextNamespace string `yaml:"kubeContextNamespace" json:"kubeContextNamespace"`
	// Deprecated: use KubeContextNamespace. Accepted as a migration alias.
	GrafanaNamespace   string            `yaml:"grafanaNamespace,omitempty" json:"grafanaNamespace,omitempty"`
	ConnectionMode     string            `yaml:"connectionMode" json:"connectionMode"`
	KubescapeNamespace string            `yaml:"kubescapeNamespace" json:"kubescapeNamespace"`
	DisplayName        string            `yaml:"displayName" json:"displayName"`
	Credential         CredentialProfile `yaml:"credential" json:"credential"`
	PolicyGeneration   string            `yaml:"policyGeneration" json:"policyGeneration"`
	NamespaceCeiling   []string          `yaml:"namespaceCeiling" json:"namespaceCeiling"`
	Bindings           []Binding         `yaml:"bindings" json:"bindings"`
	EvidenceMode       string            `yaml:"evidenceMode" json:"evidenceMode"`
	Sync               SyncConfig        `yaml:"sync" json:"sync"`
	Limits             LimitsConfig      `yaml:"limits" json:"limits"`

	// SourcePath is populated on load; not accepted from input.
	SourcePath string `yaml:"-" json:"-"`
}

type CredentialProfile struct {
	KubeconfigPath string `yaml:"kubeconfigPath" json:"kubeconfigPath"`
	Context        string `yaml:"context" json:"context"`
	AllowedRoot    string `yaml:"allowedRoot" json:"allowedRoot"`
}

type Binding struct {
	Role          string   `yaml:"role" json:"role"`
	Namespaces    []string `yaml:"namespaces" json:"namespaces"`
	ClusterScoped bool     `yaml:"clusterScoped" json:"clusterScoped"`
	Unrestricted  bool     `yaml:"unrestricted" json:"unrestricted"`
	Operate       bool     `yaml:"operate" json:"operate"`
}

type SyncConfig struct {
	VMSIntervalSeconds       int `yaml:"vmsIntervalSeconds" json:"vmsIntervalSeconds"`
	VMIntervalSeconds        int `yaml:"vmIntervalSeconds" json:"vmIntervalSeconds"`
	WCSSIntervalSeconds      int `yaml:"wcssIntervalSeconds" json:"wcssIntervalSeconds"`
	WCSIntervalSeconds       int `yaml:"wcsIntervalSeconds" json:"wcsIntervalSeconds"`
	DiscoveryIntervalSeconds int `yaml:"discoveryIntervalSeconds" json:"discoveryIntervalSeconds"`
	RevalidationSeconds      int `yaml:"revalidationSeconds" json:"revalidationSeconds"`
	StaleServeSeconds        int `yaml:"staleServeSeconds" json:"staleServeSeconds"`
	OldScanSeconds           int `yaml:"oldScanSeconds" json:"oldScanSeconds"`
	InitialPassBudgetSeconds int `yaml:"initialPassBudgetSeconds" json:"initialPassBudgetSeconds"`
	RegularPassBudgetSeconds int `yaml:"regularPassBudgetSeconds" json:"regularPassBudgetSeconds"`
	EnrichmentSliceSeconds   int `yaml:"enrichmentSliceSeconds" json:"enrichmentSliceSeconds"`
	SyncCooldownSeconds      int `yaml:"syncCooldownSeconds" json:"syncCooldownSeconds"`
}

type LimitsConfig struct {
	RequestsPerSecond     float64 `yaml:"requestsPerSecond" json:"requestsPerSecond"`
	Burst                 int     `yaml:"burst" json:"burst"`
	GETWorkers            int     `yaml:"getWorkers" json:"getWorkers"`
	HeavyGETWorkers       int     `yaml:"heavyGetWorkers" json:"heavyGetWorkers"`
	EnrichmentWorkers     int     `yaml:"enrichmentWorkers" json:"enrichmentWorkers"`
	ListPageSize          int     `yaml:"listPageSize" json:"listPageSize"`
	MaxObjectsPerSource   int     `yaml:"maxObjectsPerSource" json:"maxObjectsPerSource"`
	MaxListPageBytes      int64   `yaml:"maxListPageBytes" json:"maxListPageBytes"`
	MaxObjectBytes        int64   `yaml:"maxObjectBytes" json:"maxObjectBytes"`
	MaxConcurrentDecode   int64   `yaml:"maxConcurrentDecodeBytes" json:"maxConcurrentDecodeBytes"`
	HealthTimeoutSeconds  int     `yaml:"healthTimeoutSeconds" json:"healthTimeoutSeconds"`
	ListTimeoutSeconds    int     `yaml:"listTimeoutSeconds" json:"listTimeoutSeconds"`
	GetTimeoutSeconds     int     `yaml:"getTimeoutSeconds" json:"getTimeoutSeconds"`
	QueryTimeoutSeconds   int     `yaml:"queryTimeoutSeconds" json:"queryTimeoutSeconds"`
	MaxResponseBytes      int64   `yaml:"maxResponseBytes" json:"maxResponseBytes"`
	MaxRequestTargetBytes int     `yaml:"maxRequestTargetBytes" json:"maxRequestTargetBytes"`
	MaxSyncBodyBytes      int64   `yaml:"maxSyncBodyBytes" json:"maxSyncBodyBytes"`
	QueryConcurrency      int     `yaml:"queryConcurrency" json:"queryConcurrency"`
	QueryWaiters          int     `yaml:"queryWaiters" json:"queryWaiters"`
}

func DefaultSyncConfig() SyncConfig {
	return SyncConfig{
		VMSIntervalSeconds:       60,
		VMIntervalSeconds:        120,
		WCSSIntervalSeconds:      120,
		WCSIntervalSeconds:       120,
		DiscoveryIntervalSeconds: 900,
		RevalidationSeconds:      900,
		StaleServeSeconds:        1800,
		OldScanSeconds:           86400,
		InitialPassBudgetSeconds: 600,
		RegularPassBudgetSeconds: 180,
		EnrichmentSliceSeconds:   30,
		SyncCooldownSeconds:      60,
	}
}

func DefaultLimitsConfig() LimitsConfig {
	return LimitsConfig{
		RequestsPerSecond:     10,
		Burst:                 20,
		GETWorkers:            4,
		HeavyGETWorkers:       2,
		EnrichmentWorkers:     1,
		ListPageSize:          200,
		MaxObjectsPerSource:   20000,
		MaxListPageBytes:      16 << 20,
		MaxObjectBytes:        32 << 20,
		MaxConcurrentDecode:   128 << 20,
		HealthTimeoutSeconds:  5,
		ListTimeoutSeconds:    15,
		GetTimeoutSeconds:     30,
		QueryTimeoutSeconds:   5,
		MaxResponseBytes:      2 << 20,
		MaxRequestTargetBytes: 8 << 10,
		MaxSyncBodyBytes:      1 << 10,
		QueryConcurrency:      16,
		QueryWaiters:          32,
	}
}

func defaultProfile() Profile {
	return Profile{
		KubescapeNamespace: "kubescape",
		EvidenceMode:       EvidenceModeSanitized,
		Sync:               DefaultSyncConfig(),
		Limits:             DefaultLimitsConfig(),
	}
}

var k8sNamespacePattern = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
var profileIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._~-]*$`)

func validNamespace(s string) bool {
	return len(s) > 0 && len(s) <= 63 && k8sNamespacePattern.MatchString(s)
}

// LoadProfile reads a strict YAML/JSON profile from a fixed operator path.
func LoadProfile(path string) (*Profile, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("profile path is required")
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("profile path must be absolute")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("profile unavailable: %w", err)
	}
	if info.IsDir() || info.Size() > 1<<20 {
		return nil, errors.New("profile must be a regular file no larger than 1 MiB")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read profile: %w", err)
	}
	// Parse over defaults using a strict decoder so unknown keys fail closed.
	p := defaultProfile()
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("invalid profile: %w", sanitizedYAMLError(err))
	}
	p.SourcePath = path
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func sanitizedYAMLError(err error) error {
	msg := err.Error()
	// YAML type errors can echo values; only extract a safe unknown-field
	// diagnostic, otherwise keep just the structural prefix.
	if idx := strings.Index(msg, "field "); idx >= 0 {
		rest := msg[idx+len("field "):]
		if end := strings.IndexAny(rest, " \n\r\t"); end > 0 {
			field := rest[:end]
			if len(field) <= 128 && profileIDPattern.MatchString(field) {
				return fmt.Errorf("unknown field %s", field)
			}
		}
	}
	if i := strings.Index(msg, ":\n"); i >= 0 {
		msg = msg[:i]
	}
	if len(msg) > 200 {
		msg = msg[:200]
	}
	return errors.New(msg)
}

// ParseProfileJSON decodes and validates a profile from Grafana plugin
// jsonData. It applies the same strict defaults, unknown-field rejection,
// policy validation and credential rules as a deployment-owned file.
func ParseProfileJSON(raw []byte) (*Profile, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, errors.New("profile settings are required")
	}
	p := defaultProfile()
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("invalid profile settings: %w", sanitizedJSONProfileError(err))
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, errors.New("invalid profile settings: unexpected trailing content")
	}
	p.SourcePath = "jsonData"
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// sanitizedJSONProfileError keeps validation diagnostics useful without
// echoing arbitrary configured values into logs or API errors.
func sanitizedJSONProfileError(err error) error {
	if errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.EOF) {
		return errors.New("malformed JSON")
	}
	var syntaxErr *json.SyntaxError
	if errors.As(err, &syntaxErr) {
		return errors.New("malformed JSON")
	}
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		field := strings.TrimSpace(typeErr.Field)
		if field != "" && len(field) <= 128 {
			return fmt.Errorf("field %s has an invalid type", field)
		}
		return errors.New("a field has an invalid type")
	}
	msg := err.Error()
	const unknownPrefix = "json: unknown field "
	if strings.HasPrefix(msg, unknownPrefix) {
		field := strings.Trim(strings.TrimPrefix(msg, unknownPrefix), "\"")
		if len(field) > 128 {
			field = field[:128]
		}
		if field != "" {
			return fmt.Errorf("unknown field %s", field)
		}
		return errors.New("unknown field")
	}
	return errors.New("unsupported or malformed profile settings")
}

// ParseProfileForTest decodes and validates from bytes; used by tests.
func ParseProfileForTest(raw []byte, sourcePath string) (*Profile, error) {
	p := defaultProfile()
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("invalid profile: %w", sanitizedYAMLError(err))
	}
	p.SourcePath = sourcePath
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func (p *Profile) normalizeNamespaceAlias() error {
	if p == nil || p.GrafanaNamespace == "" {
		return nil
	}
	if p.KubeContextNamespace != "" && p.KubeContextNamespace != p.GrafanaNamespace {
		return errors.New("specify only kubeContextNamespace; grafanaNamespace is deprecated")
	}
	p.KubeContextNamespace = p.GrafanaNamespace
	p.GrafanaNamespace = ""
	return nil
}

func (p *Profile) Validate() error {
	if err := p.normalizeNamespaceAlias(); err != nil {
		return err
	}
	if !profileIDPattern.MatchString(p.ProfileID) || len(p.ProfileID) > 160 {
		return errors.New("profileId is required and must be a stable identifier")
	}
	if !domain.ValidClusterID(p.ClusterID) {
		return errors.New("clusterId is required and must be a stable identifier")
	}
	if p.AppID != PluginID {
		return errors.New("appId must match apoorva64-kubescape-app")
	}
	if !validNamespace(p.KubeContextNamespace) {
		return errors.New("kubeContextNamespace is required and must be an exact trusted namespace")
	}
	if p.KubescapeNamespace == "" {
		p.KubescapeNamespace = "kubescape"
	}
	if !validNamespace(p.KubescapeNamespace) {
		return errors.New("kubescapeNamespace is invalid")
	}
	if len(p.DisplayName) > 80 {
		return errors.New("displayName exceeds 80 characters")
	}
	if p.PolicyGeneration == "" || len(p.PolicyGeneration) > 160 || !profileIDPattern.MatchString(p.PolicyGeneration) {
		return errors.New("policyGeneration is required")
	}
	switch p.ConnectionMode {
	case ConnectionInCluster:
		if p.Credential.KubeconfigPath != "" || p.Credential.AllowedRoot != "" || p.Credential.Context != "" {
			return errors.New("in-cluster mode must not configure a kubeconfig")
		}
	case ConnectionMounted:
		if err := validateKubeconfigMount(p.Credential); err != nil {
			return err
		}
	case ConnectionDevLocal:
		if !DevLocalAllowed() {
			return errors.New("dev-local connection mode is not enabled in this build")
		}
		if p.Credential.Context == "" {
			return errors.New("dev-local mode requires an explicit context")
		}
		if strings.TrimSpace(p.Credential.KubeconfigPath) == "" || !filepath.IsAbs(p.Credential.KubeconfigPath) {
			return errors.New("dev-local mode requires an explicit absolute kubeconfigPath")
		}
		if err := validateKubeconfigMount(p.Credential); err != nil {
			return err
		}
	default:
		return errors.New("connectionMode must be in-cluster or mounted-kubeconfig")
	}
	if p.EvidenceMode == "" {
		p.EvidenceMode = EvidenceModeSanitized
	}
	if p.EvidenceMode != EvidenceModeSanitized && p.EvidenceMode != EvidenceModeDisabled {
		return errors.New("evidenceMode must be sanitized or disabled")
	}
	if len(p.NamespaceCeiling) == 0 {
		return errors.New("namespaceCeiling must list authorized namespaces or \"*\"")
	}
	ceiling := make(map[string]bool, len(p.NamespaceCeiling))
	ceilingAll := false
	for _, ns := range p.NamespaceCeiling {
		if ns == AllNamespaces {
			if len(p.NamespaceCeiling) != 1 {
				return errors.New("namespaceCeiling wildcard must be the only entry")
			}
			ceilingAll = true
			continue
		}
		if !validNamespace(ns) {
			return errors.New("namespaceCeiling contains an invalid namespace name")
		}
		if ceiling[ns] {
			return errors.New("namespaceCeiling contains duplicate namespaces")
		}
		ceiling[ns] = true
	}
	if len(p.Bindings) == 0 {
		return errors.New("bindings must include an explicit Admin binding")
	}
	seenRoles := map[string]bool{}
	hasAdmin := false
	for i := range p.Bindings {
		b := &p.Bindings[i]
		switch b.Role {
		case "Admin", "Editor", "Viewer":
		default:
			return errors.New("binding role must be Admin, Editor or Viewer")
		}
		if seenRoles[b.Role] {
			return errors.New("duplicate binding for role")
		}
		seenRoles[b.Role] = true
		if b.Role == "Admin" {
			hasAdmin = true
		}
		if len(b.Namespaces) == 0 {
			return errors.New("each binding must list at least one namespace")
		}
		bindingAll := false
		seenNS := map[string]bool{}
		for _, ns := range b.Namespaces {
			if ns == AllNamespaces {
				if len(b.Namespaces) != 1 {
					return errors.New("binding namespace wildcard must be the only entry")
				}
				bindingAll = true
				continue
			}
			if !validNamespace(ns) || (!ceilingAll && !ceiling[ns]) {
				return errors.New("binding namespace is outside the deployment ceiling")
			}
			if seenNS[ns] {
				return errors.New("binding contains duplicate namespaces")
			}
			seenNS[ns] = true
		}
		if !bindingAll && len(seenNS) == 0 {
			return errors.New("each binding must list at least one namespace")
		}
		if b.Operate && !b.Unrestricted {
			return errors.New("operate action requires an unrestricted binding")
		}
	}
	if !hasAdmin {
		return errors.New("bindings must include the provisioned Admin role")
	}
	if err := validateSync(&p.Sync); err != nil {
		return err
	}
	if err := validateLimits(&p.Limits); err != nil {
		return err
	}
	return nil
}

func validateKubeconfigMount(c CredentialProfile) error {
	if !filepath.IsAbs(c.AllowedRoot) {
		return errors.New("credential.allowedRoot must be absolute")
	}
	if c.Context == "" || len(c.Context) > 253 {
		return errors.New("credential.context is required")
	}
	if !filepath.IsAbs(c.KubeconfigPath) {
		return errors.New("credential.kubeconfigPath must be absolute")
	}
	rootResolved, err := filepath.EvalSymlinks(filepath.Clean(c.AllowedRoot))
	if err != nil {
		return errors.New("credential.allowedRoot is unavailable")
	}
	// Resolve the full path so projected secret symlinks remain valid while
	// symlinks escaping the approved mount are rejected.
	resolved, err := filepath.EvalSymlinks(filepath.Clean(c.KubeconfigPath))
	if err != nil {
		return errors.New("credential path is outside the approved mount")
	}
	rel, err := filepath.Rel(rootResolved, resolved)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return errors.New("credential path is outside the approved mount")
	}
	info, err := os.Stat(resolved)
	if err != nil || !info.Mode().IsRegular() {
		return errors.New("credential file is unavailable")
	}
	return nil
}

func validateSync(s *SyncConfig) error {
	d := DefaultSyncConfig()
	mergeInt := func(dst *int, def, min, max int) error {
		if *dst == 0 {
			*dst = def
		}
		if *dst < min || *dst > max {
			return errors.New("sync interval or budget out of range")
		}
		return nil
	}
	checks := []struct {
		dst           *int
		def, min, max int
	}{
		{&s.VMSIntervalSeconds, d.VMSIntervalSeconds, 10, 3600},
		{&s.VMIntervalSeconds, d.VMIntervalSeconds, 10, 3600},
		{&s.WCSSIntervalSeconds, d.WCSSIntervalSeconds, 10, 3600},
		{&s.WCSIntervalSeconds, d.WCSIntervalSeconds, 10, 3600},
		{&s.DiscoveryIntervalSeconds, d.DiscoveryIntervalSeconds, 60, 86400},
		{&s.RevalidationSeconds, d.RevalidationSeconds, 60, 86400},
		{&s.StaleServeSeconds, d.StaleServeSeconds, 60, 86400},
		{&s.OldScanSeconds, d.OldScanSeconds, 300, 30 * 86400},
		{&s.InitialPassBudgetSeconds, d.InitialPassBudgetSeconds, 30, 3600},
		{&s.RegularPassBudgetSeconds, d.RegularPassBudgetSeconds, 15, 1800},
		{&s.EnrichmentSliceSeconds, d.EnrichmentSliceSeconds, 5, 300},
		{&s.SyncCooldownSeconds, d.SyncCooldownSeconds, 15, 3600},
	}
	for _, c := range checks {
		if err := mergeInt(c.dst, c.def, c.min, c.max); err != nil {
			return err
		}
	}
	return nil
}

func validateLimits(l *LimitsConfig) error {
	d := DefaultLimitsConfig()
	if l.RequestsPerSecond == 0 {
		l.RequestsPerSecond = d.RequestsPerSecond
	}
	if l.RequestsPerSecond < 0.5 || l.RequestsPerSecond > 100 {
		return errors.New("limits.requestsPerSecond out of range")
	}
	intFields := []struct {
		dst           *int
		def, min, max int
	}{
		{&l.Burst, d.Burst, 1, 200},
		{&l.GETWorkers, d.GETWorkers, 1, 16},
		{&l.HeavyGETWorkers, d.HeavyGETWorkers, 1, 8},
		{&l.EnrichmentWorkers, d.EnrichmentWorkers, 1, 1},
		{&l.ListPageSize, d.ListPageSize, 20, 500},
		{&l.MaxObjectsPerSource, d.MaxObjectsPerSource, 100, 20000},
		{&l.HealthTimeoutSeconds, d.HealthTimeoutSeconds, 1, 30},
		{&l.ListTimeoutSeconds, d.ListTimeoutSeconds, 1, 60},
		{&l.GetTimeoutSeconds, d.GetTimeoutSeconds, 1, 120},
		{&l.QueryTimeoutSeconds, d.QueryTimeoutSeconds, 1, 30},
		{&l.MaxRequestTargetBytes, d.MaxRequestTargetBytes, 1024, 65536},
		{&l.QueryConcurrency, d.QueryConcurrency, 1, 64},
		{&l.QueryWaiters, d.QueryWaiters, 0, 256},
	}
	for _, f := range intFields {
		if *f.dst == 0 {
			*f.dst = f.def
		}
		if *f.dst < f.min || *f.dst > f.max {
			return errors.New("limits value out of range")
		}
	}
	byteFields := []struct {
		dst           *int64
		def, min, max int64
	}{
		{&l.MaxListPageBytes, d.MaxListPageBytes, 1 << 20, 64 << 20},
		{&l.MaxObjectBytes, d.MaxObjectBytes, 1 << 20, 64 << 20},
		{&l.MaxConcurrentDecode, d.MaxConcurrentDecode, 16 << 20, 256 << 20},
		{&l.MaxResponseBytes, d.MaxResponseBytes, 64 << 10, 16 << 20},
		{&l.MaxSyncBodyBytes, d.MaxSyncBodyBytes, 16, 4096},
	}
	for _, f := range byteFields {
		if *f.dst == 0 {
			*f.dst = f.def
		}
		if *f.dst < f.min || *f.dst > f.max {
			return errors.New("limits byte bound out of range")
		}
	}
	return nil
}

// DisplayClusterName is the bounded plain-text cluster label.
func (p *Profile) DisplayClusterName(uiLabel string) string {
	l, truncated := domain.SanitizeText(uiLabel, 80)
	if l != "" && !truncated {
		return l
	}
	if p.DisplayName != "" {
		if l, _ := domain.SanitizeText(p.DisplayName, 80); l != "" {
			return l
		}
	}
	return p.ClusterID
}

// CeilingAllowsAllNamespaces reports whether the deployment ceiling uses the
// explicit all-namespaces wildcard.
func (p *Profile) CeilingAllowsAllNamespaces() bool {
	if p == nil {
		return false
	}
	for _, ns := range p.NamespaceCeiling {
		if ns == AllNamespaces {
			return true
		}
	}
	return false
}

// NamespaceCeilingAllows reports whether a namespace is within the deployment
// ceiling, including the explicit all-namespaces wildcard.
func (p *Profile) NamespaceCeilingAllows(namespace string) bool {
	if p == nil || namespace == "" {
		return false
	}
	for _, ns := range p.NamespaceCeiling {
		if ns == AllNamespaces || ns == namespace {
			return true
		}
	}
	return false
}

// ProfileFingerprint returns a stable digest of the deployment policy.
func (p *Profile) ProfileFingerprint() string {
	type fp struct {
		ProfileID            string
		ClusterID            string
		KubeContextNamespace string
		KubescapeNamespace   string
		PolicyGeneration     string
		Ceiling              []string
		Bindings             []Binding
		EvidenceMode         string
		CatalogRevision      string `json:"-"`
	}
	ceiling := append([]string(nil), p.NamespaceCeiling...)
	sort.Strings(ceiling)
	bindings := append([]Binding(nil), p.Bindings...)
	sort.Slice(bindings, func(i, j int) bool { return bindings[i].Role < bindings[j].Role })
	b := fp{
		ProfileID: p.ProfileID, ClusterID: p.ClusterID, KubeContextNamespace: p.KubeContextNamespace,
		KubescapeNamespace: p.KubescapeNamespace, PolicyGeneration: p.PolicyGeneration,
		Ceiling: ceiling, Bindings: bindings, EvidenceMode: p.EvidenceMode,
	}
	raw, _ := json.Marshal(b)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// GenerationSourceState is used for instance lifecycle checks.
func (p *Profile) PolicyTime() time.Time { return time.Now().UTC() }
