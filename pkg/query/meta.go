package query

import (
	"sort"
	"strings"
	"time"

	"github.com/myorg/backend/pkg/api/dto"
	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/store"
)

func formatTime(t *time.Time) *string {
	if t == nil || t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339Nano)
	return &s
}

func (e *Engine) opsSnapshot() (*store.Ops, store.DomainOps, *Error) {
	ops := e.Store.Ops()
	if ops == nil {
		return nil, store.DomainOps{}, ErrInitializing()
	}
	return ops, store.DomainOps{}, nil
}

type domainRead struct {
	ops               *store.Ops
	domainOps         store.DomainOps
	now               time.Time
	stale             bool
	accessDenied      bool
	unavailable       bool
	refreshing        bool
	lastSyncAt        *time.Time
	lastAttemptAt     *time.Time
	lastGoodInventory *time.Time
}

func (e *Engine) readGate(domainName string, snapPresent bool, lastSyncAt *time.Time) (*domainRead, *Error) {
	ops := e.Store.Ops()
	now := e.now()
	if ops == nil {
		return nil, ErrInitializing()
	}
	dops, ok := ops.Domains[domainName]
	if !ok {
		return nil, ErrInitializing()
	}
	if dops.AccessDenied {
		return nil, ErrSourceAccessDenied()
	}
	if !snapPresent {
		if dops.Unavailable {
			return nil, ErrSyncUnavailable()
		}
		return nil, ErrInitializing()
	}
	if dops.Initializing {
		return nil, ErrInitializing()
	}
	read := &domainRead{
		ops: ops, domainOps: dops, now: now,
		refreshing:        dops.Refreshing,
		lastSyncAt:        dops.LastSyncAt,
		lastAttemptAt:     dops.LastSyncAttemptAt,
		lastGoodInventory: dops.LastGoodInventoryAt,
	}
	if read.lastSyncAt == nil {
		read.lastSyncAt = lastSyncAt
	}
	problem := dops.Unavailable || dops.Stale
	if problem {
		lastGood := dops.LastGoodInventoryAt
		if lastGood == nil {
			lastGood = read.lastSyncAt
		}
		if lastGood == nil {
			return nil, ErrSyncUnavailable()
		}
		if now.Sub(*lastGood) > e.staleServe() {
			return nil, ErrSyncUnavailable()
		}
		read.stale = true
	}
	return read, nil
}

func (e *Engine) vulnerabilityRead() (*store.VulnerabilitySnapshot, *domainRead, *Error) {
	snap := e.Store.Vulnerabilities()
	var last *time.Time
	if snap != nil {
		last = snap.LastSyncAt
	}
	read, err := e.readGate("vulnerabilities", snap != nil, last)
	return snap, read, err
}

func (e *Engine) complianceRead() (*store.ComplianceSnapshot, *domainRead, *Error) {
	snap := e.Store.Compliance()
	var last *time.Time
	if snap != nil {
		last = snap.LastSyncAt
	}
	read, err := e.readGate("compliance", snap != nil, last)
	return snap, read, err
}

func scanAgeTimes(times []*time.Time, threshold time.Duration, now time.Time) (lastAt, oldestAt *string, unknown int, age string) {
	var minT, maxT time.Time
	known := 0
	oldCount := 0
	cutoff := now.Add(-threshold)
	for _, t := range times {
		if t == nil || t.IsZero() {
			unknown++
			continue
		}
		utc := t.UTC()
		known++
		if minT.IsZero() || utc.Before(minT) {
			minT = utc
		}
		if maxT.IsZero() || utc.After(maxT) {
			maxT = utc
		}
		if utc.Before(cutoff) {
			oldCount++
		}
	}
	if known == 0 {
		return nil, nil, unknown, dto.ScanAgeUnknown
	}
	lastAt = formatTime(&maxT)
	oldestAt = formatTime(&minT)
	switch {
	case unknown > 0:
		age = dto.ScanAgeMixed
	case oldCount == known:
		age = dto.ScanAgeOld
	case oldCount > 0:
		age = dto.ScanAgeMixed
	default:
		age = dto.ScanAgeCurrent
	}
	return lastAt, oldestAt, unknown, age
}

func scopedGapMatches(g store.ScopeGap, scope *policy.Scope, inv Inventory) bool {
	if scope == nil {
		return false
	}
	if g.Global {
		return scope.Unrestricted
	}
	if g.ClusterScoped {
		if !scope.ClusterScoped || len(inv.Namespaces) > 0 {
			return false
		}
		return true
	}
	if g.Namespace == "" {
		return false
	}
	if !scope.HasNamespace(g.Namespace) {
		return false
	}
	if len(inv.Namespaces) > 0 && !inv.hasNamespace(g.Namespace) {
		return false
	}
	return true
}

func hasScopedGap(gaps []store.ScopeGap, scope *policy.Scope, inv Inventory) bool {
	for _, g := range gaps {
		if scopedGapMatches(g, scope, inv) {
			return true
		}
	}
	return false
}

// baseSourceWarnings keeps only infrastructure warnings with no hidden
// record counts. Scoped record warnings are rebuilt from the authorized view.
func baseSourceWarnings(in []store.Warning, inv Inventory) []dto.Warning {
	out := make([]dto.Warning, 0, 4)
	seen := map[string]bool{}
	for _, w := range in {
		if w.Count != nil {
			continue
		}
		if w.Namespace != "" || w.ClusterScoped {
			continue
		}
		code := strings.TrimSpace(w.Code)
		msg := strings.TrimSpace(w.Message)
		if code == "" || len(code) > 80 || msg == "" || len(msg) > 320 {
			continue
		}
		if code == "partial_data" || code == "pending_records" || code == "omitted_matches" || code == "unknown_severity" || code == "unresolved_references" || code == "quarantined_records" {
			continue
		}
		if seen[code] {
			continue
		}
		seen[code] = true
		out = append(out, dto.Warning{Code: code, Message: msg, Count: nil})
	}
	return out
}

func appendWarning(list []dto.Warning, code, message string, count *int) []dto.Warning {
	if len(code) == 0 || len(code) > 80 || len(message) == 0 || len(message) > 320 {
		return list
	}
	// Merge duplicate codes by summing counts when both have counts.
	for i := range list {
		if list[i].Code == code && list[i].Message == message {
			if list[i].Count != nil && count != nil {
				v := *list[i].Count + *count
				list[i].Count = &v
			}
			return list
		}
	}
	if len(list) >= 20 {
		return list
	}
	list = append(list, dto.Warning{Code: code, Message: message, Count: count})
	return list
}

func capWarnings(in []dto.Warning) []dto.Warning {
	if in == nil {
		return []dto.Warning{}
	}
	if len(in) > 20 {
		in = in[:20]
	}
	// Ensure non-nil slices where required.
	out := make([]dto.Warning, len(in))
	copy(out, in)
	return out
}

func buildMeta(domainName string, scope *policy.Scope, revision string, catalogRevision *string, state string, refreshing bool, lastScan, oldestScan *string, unknownScanTimes int, scanAge string, read *domainRead, warnings []dto.Warning, now time.Time) dto.Meta {
	var lastSync, lastAttempt *string
	if read != nil {
		lastSync = formatTime(read.lastSyncAt)
		lastAttempt = formatTime(read.lastAttemptAt)
	}
	return dto.Meta{
		Domain:            domainName,
		Revision:          revision,
		CatalogRevision:   catalogRevision,
		State:             state,
		Refreshing:        refreshing,
		ScanAge:           scanAge,
		LastScanAt:        lastScan,
		OldestScanAt:      oldestScan,
		UnknownScanTimes:  unknownScanTimes,
		LastSyncAt:        lastSync,
		LastSyncAttemptAt: lastAttempt,
		GeneratedAt:       now.UTC().Format(time.RFC3339Nano),
		Warnings:          capWarnings(warnings),
	}
}

func sortedSeverityKeys(counts map[string]int) []string {
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func caseFold(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
