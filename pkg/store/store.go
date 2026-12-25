// Package store owns atomic publication of immutable domain snapshots and the
// bounded operational status surface.
package store

import (
	"sync/atomic"
	"time"

	"github.com/myorg/backend/pkg/domain"
)

type Warning struct {
	Code          string
	Message       string
	Count         *int
	Namespace     string
	ClusterScoped bool
	Global        bool
}

type ScopeGap struct {
	Namespace     string
	ClusterScoped bool
	Global        bool
}

type VulnerabilitySnapshot struct {
	Data              domain.VulnerabilityData
	Partial           bool
	Warnings          []Warning
	Gaps              []ScopeGap
	LastSyncAt        *time.Time
	LastSyncAttemptAt *time.Time
}

type ComplianceSnapshot struct {
	Data              domain.ComplianceData
	Partial           bool
	Warnings          []Warning
	Gaps              []ScopeGap
	LastSyncAt        *time.Time
	LastSyncAttemptAt *time.Time
}

type SourceStatus struct {
	Resource        string
	Available       bool
	Required        bool
	VersionMode     string
	LastInventoryAt *time.Time
	Pending         int
	ErrorCode       *string
}

type DomainOps struct {
	State               string
	Refreshing          bool
	LastSyncAt          *time.Time
	LastSyncAttemptAt   *time.Time
	Pending             int
	IntervalSeconds     int
	Warnings            []Warning
	Stale               bool
	StaleSince          *time.Time
	LastGoodInventoryAt *time.Time
	AccessDenied        bool
	Initializing        bool
	Unavailable         bool
}

type SyncProgress struct {
	Active    bool
	Phase     string
	Completed int
	Total     int
	Percent   int
}

type Ops struct {
	ReplicaID           string
	ProfileID           string
	ClusterName         string
	ConnectionMode      string
	OperatorNamespace   string
	KubernetesVersion   *string
	Reachable           *bool
	CheckedAt           *time.Time
	Sources             []SourceStatus
	Domains             map[string]DomainOps
	OrphanedReports     *int
	UnattributedRecords *int
	Progress            SyncProgress
}

// Manager atomically publishes domain snapshots and operational state.
type Manager struct {
	vuln       atomic.Pointer[VulnerabilitySnapshot]
	compliance atomic.Pointer[ComplianceSnapshot]
	ops        atomic.Pointer[Ops]
}

func NewManager() *Manager { return &Manager{} }

func (m *Manager) PublishVulnerabilities(s *VulnerabilitySnapshot) { m.vuln.Store(s) }
func (m *Manager) Vulnerabilities() *VulnerabilitySnapshot         { return m.vuln.Load() }
func (m *Manager) PublishCompliance(s *ComplianceSnapshot)         { m.compliance.Store(s) }
func (m *Manager) Compliance() *ComplianceSnapshot                 { return m.compliance.Load() }
func (m *Manager) PublishOps(o *Ops)                               { m.ops.Store(o) }
func (m *Manager) Ops() *Ops                                       { return m.ops.Load() }

// CopyTime copies a UTC time pointer for safe publication.
func CopyTime(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

func CopyWarnings(in []Warning) []Warning {
	if in == nil {
		return []Warning{}
	}
	return append([]Warning(nil), in...)
}

func CopyDomainOps(in DomainOps) DomainOps {
	out := in
	out.LastSyncAt = CopyTime(in.LastSyncAt)
	out.LastSyncAttemptAt = CopyTime(in.LastSyncAttemptAt)
	out.StaleSince = CopyTime(in.StaleSince)
	out.LastGoodInventoryAt = CopyTime(in.LastGoodInventoryAt)
	out.Warnings = CopyWarnings(in.Warnings)
	return out
}

func CopySourceStatus(in []SourceStatus) []SourceStatus {
	out := make([]SourceStatus, len(in))
	for i, s := range in {
		out[i] = s
		out[i].LastInventoryAt = CopyTime(s.LastInventoryAt)
		if s.ErrorCode != nil {
			v := *s.ErrorCode
			out[i].ErrorCode = &v
		}
	}
	return out
}
