package syncer

import (
	"context"
	"sort"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/myorg/backend/pkg/domain"
	"github.com/myorg/backend/pkg/kubescape"
	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/store"
	"github.com/myorg/backend/pkg/telemetry"
)

func metaAnnotation(m kubescape.ObjectMetadata, key string) string {
	if m.Annotations == nil {
		return ""
	}
	return strings.TrimSpace(m.Annotations["kubescape.io/"+key])
}

func metaLabel(m kubescape.ObjectMetadata, key string) string {
	if m.Labels == nil {
		return ""
	}
	return strings.TrimSpace(m.Labels["kubescape.io/"+key])
}

func (s *Syncer) runPass(ctx context.Context, force bool) {
	ctx, span := telemetry.StartSpan(ctx, "kubescape.sync.pass",
		attribute.Bool("kubescape.sync.force", force),
	)
	s.passMu.Lock()
	defer s.passMu.Unlock()
	defer func() {
		result := "completed"
		if ctx.Err() != nil {
			result = "canceled"
		}
		span.SetAttributes(
			attribute.String("kubescape.sync.result", result),
			attribute.String("kubescape.sync.vulnerabilities_state", s.domainState(domainVuln)),
			attribute.String("kubescape.sync.compliance_state", s.domainState(domainComp)),
		)
		telemetry.EndSpan(span, "")
	}()

	s.loopMu.Lock()
	s.running = true
	s.loopMu.Unlock()
	defer func() {
		s.loopMu.Lock()
		s.running = false
		s.queued = false
		s.loopMu.Unlock()
	}()

	now := s.now().UTC()
	passStart := time.Now()
	didGet := map[string]bool{}
	active := map[string]bool{}
	startedRefresh := map[string]bool{}
	// Capture the attempt start once per active domain in this pass.
	attemptStart := map[string]time.Time{}
	beginDomain := func(domainName string) {
		if _, ok := attemptStart[domainName]; !ok {
			attemptStart[domainName] = now
			s.lastAttempt[domainName] = now
		}
		active[domainName] = true
		if !s.refreshing[domainName] {
			s.refreshing[domainName] = true
			startedRefresh[domainName] = true
		}
	}
	stopRefresh := func() {
		for d := range startedRefresh {
			s.refreshing[d] = false
			delete(startedRefresh, d)
		}
	}

	if ctx.Err() != nil {
		return
	}

	discInterval := time.Duration(s.profile.Sync.DiscoveryIntervalSeconds) * time.Second
	discoveryDue := force || s.discoveryTry.IsZero() || now.Sub(s.discoveryTry) >= discInterval
	if discoveryDue {
		s.discoveryTry = now
		if err := s.doDiscover(ctx, now); err != nil {
			if ctx.Err() != nil {
				return
			}
		}
	}

	// If discovery has never succeeded, there is no usable adapter to poll.
	if s.discovery == nil {
		beginDomain(domainVuln)
		beginDomain(domainComp)
		s.computeDomainHealth(now, attemptStart)
		stopRefresh()
		s.buildAndPublish(ctx, now, attemptStart, false)
		s.observeSyncTelemetry(passStart, attemptStart, didGet)
		return
	}

	for _, spec := range kubescape.Resources {
		if ctx.Err() != nil {
			break
		}
		if !s.enabledSource(spec.Source) {
			continue
		}
		domainName := spec.Domain
		sc := s.sources[spec.Source]
		base := s.jitter(spec.Source, s.intervalFor(spec.Source))
		due := force
		if sc.lastAttemptAt == nil || sc.lastAttemptAt.IsZero() {
			due = true
		} else if now.Sub(*sc.lastAttemptAt) >= base {
			due = true
		}
		if due {
			if !s.sourceDiscovered(spec.Source) {
				if s.discoveryDeny {
					sc.lastErrorCode = "source_forbidden"
				} else {
					if ds, ok := s.discovery.Sources[spec.Source]; !ok || !ds.Present {
						sc.lastErrorCode = "resource_unavailable"
					} else if !ds.ScopeMatches {
						sc.lastErrorCode = "scope_mismatch"
					}
				}
				beginDomain(domainName)
			} else {
				sc.lastAttemptAt = &now
				beginDomain(domainName)
				s.runInventory(ctx, spec, sc, now)
			}
		} else {
			// Even when not due for inventory, pending GETs and dependencies
			// are processed below; the planning functions decide eligibility.
			if s.hasPendingWork(spec) {
				beginDomain(domainName)
			}
		}

		switch spec.Source {
		case kubescape.SourceVMS:
			sc.needed = nil
			if s.isBlockedSource(spec.Source) {
				break
			}
			jobs := s.planJobs(sc, false, false)
			if len(jobs) > 0 {
				beginDomain(domainName)
				didGet[domainName] = true
				s.executePending(ctx, spec, sc, jobs, false, false, now)
			}
		case kubescape.SourceVM:
			s.planVM(sc)
			if s.isBlockedSource(spec.Source) {
				break
			}
			// Resolve missing references before deciding activity.
			if len(s.missingVMRefs) > 0 {
				beginDomain(domainName)
			}
			jobs := s.planJobs(sc, true, false)
			if len(jobs) > 0 {
				beginDomain(domainName)
				didGet[domainName] = true
				s.executePending(ctx, spec, sc, jobs, true, false, now)
			}
		case kubescape.SourceWCSS:
			sc.needed = nil
			if s.isBlockedSource(spec.Source) {
				break
			}
			jobs := s.planJobs(sc, false, false)
			if len(jobs) > 0 {
				beginDomain(domainName)
				didGet[domainName] = true
				s.executePending(ctx, spec, sc, jobs, false, false, now)
			}
		case kubescape.SourceWCS:
			if s.profile.EvidenceMode != policy.EvidenceModeSanitized {
				sc.needed = map[string]bool{}
				break
			}
			s.planWCS(sc)
			if s.isBlockedSource(spec.Source) {
				break
			}
			jobs := s.planJobs(sc, false, true)
			if len(jobs) > 0 {
				beginDomain(domainName)
				didGet[domainName] = true
				s.executePending(ctx, spec, sc, jobs, false, true, now)
			}
		}
	}

	s.computeDomainHealth(now, attemptStart)
	stopRefresh()
	s.buildAndPublish(ctx, now, attemptStart, true)
	s.observeSyncTelemetry(passStart, attemptStart, didGet)
}

func (s *Syncer) observeSyncTelemetry(started time.Time, attempts map[string]time.Time, didGet map[string]bool) {
	for domainName := range attempts {
		result := "unchanged"
		if s.domainAccessDenied(domainName) || s.domainUnavailable[domainName] {
			result = "failed"
		} else if (domainName == domainVuln && s.vulnerabilityPending() > 0) || (domainName == domainComp && s.compliancePending() > 0) {
			result = "partial"
		} else if didGet[domainName] {
			result = "full"
		}
		telemetry.ObserveSync(domainName, result, started)
	}
}

func (s *Syncer) doDiscover(ctx context.Context, now time.Time) (err error) {
	ctx, span := telemetry.StartSpan(ctx, "kubescape.sync.discover")
	defer func() {
		span.SetAttributes(attribute.Bool("kubescape.storage.reachable", s.reachable))
		telemetry.EndSpan(span, errorCode(err))
	}()
	d, err := s.client.Discover(ctx)
	s.checkedAt = now
	if err != nil {
		s.reachable = false
		s.discoveryErr = errorCode(err)
		if kubescape.IsForbidden(err) {
			s.discoveryDeny = true
			s.discoveryErr = errorCode(err)
			s.clearAllCaches()
		}
		return err
	}
	s.discovery = d
	s.discoveryAt = now
	s.discoveryErr = ""
	s.discoveryDeny = false
	s.reachable = true
	for _, spec := range kubescape.Resources {
		if !s.enabledSource(spec.Source) {
			continue
		}
		sc := s.sources[spec.Source]
		ds, ok := d.Sources[spec.Source]
		switch {
		case !ok || !ds.Present:
			if sc.lastErrorCode == "" || sc.lastErrorCode == "resource_unavailable" || sc.lastErrorCode == "scope_mismatch" {
				sc.lastErrorCode = "resource_unavailable"
			}
		case !ds.ScopeMatches:
			sc.lastErrorCode = "scope_mismatch"
		default:
			if sc.lastErrorCode == "resource_unavailable" || sc.lastErrorCode == "scope_mismatch" || sc.lastErrorCode == "source_forbidden" || sc.lastErrorCode == "source_unauthorized" {
				sc.lastErrorCode = ""
			}
		}
	}
	return nil
}

func (s *Syncer) clearAllCaches() {
	for src, sc := range s.sources {
		sc.entries = map[string]*entry{}
		sc.inventoryCount = 0
		sc.needed = map[string]bool{}
		if s.enabledSource(src) {
			sc.lastErrorCode = "source_forbidden"
			s.authDenied[src] = true
		}
	}
	s.evidenceForbidden = true
	s.missingVMRefs = map[string]bool{}
}

func (s *Syncer) sourceDiscovered(src kubescape.Source) bool {
	if s.discoveryDeny || s.discovery == nil {
		return false
	}
	ds, ok := s.discovery.Sources[src]
	return ok && ds.Present && ds.ScopeMatches
}

func (s *Syncer) isBlockedSource(src kubescape.Source) bool {
	if s.discoveryDeny || s.authDenied[src] {
		return true
	}
	return !s.sourceDiscovered(src)
}

func (s *Syncer) hasPendingWork(spec kubescape.ResourceSpec) bool {
	sc := s.sources[spec.Source]
	if sc == nil || s.isBlockedSource(spec.Source) {
		return false
	}
	switch spec.Source {
	case kubescape.SourceVM:
		for key, e := range sc.entries {
			if sc.needsGet(key, e) {
				return true
			}
		}
		return false
	case kubescape.SourceWCS:
		for key, e := range sc.entries {
			if sc.needsGet(key, e) {
				return true
			}
		}
		return false
	default:
		return sc.pendingCount() > 0
	}
}

func (s *Syncer) runInventory(ctx context.Context, spec kubescape.ResourceSpec, sc *sourceCache, now time.Time) {
	if ctx.Err() != nil {
		return
	}
	ctx, span := telemetry.StartSpan(ctx, "kubescape.sync.inventory",
		attribute.String("kubescape.source", string(spec.Source)),
		attribute.String("kubescape.resource", spec.Resource),
	)
	var errCode string
	var itemCount int
	result := "ok"
	defer func() {
		span.SetAttributes(
			attribute.String("kubescape.sync.result", result),
			attribute.Int("kubescape.sync.object_count", itemCount),
		)
		telemetry.EndSpan(span, errCode)
	}()
	// A successful complete inventory starts a new authorization generation
	// for this source; a later forbidden GET sets it again.
	s.authDenied[spec.Source] = false
	inv, err := s.enumerate(ctx, spec)
	if err != nil {
		code := errorCode(err)
		errCode = code
		result = "error"
		sc.lastErrorCode = code
		if kubescape.IsForbidden(err) {
			if spec.Source == kubescape.SourceWCS {
				s.evidenceForbidden = true
			}
			s.authDenied[spec.Source] = true
			sc.entries = map[string]*entry{}
			sc.inventoryCount = 0
			sc.needed = map[string]bool{}
			sc.lastInventoryAt = nil
		}
		return
	}
	itemCount = len(inv.items)
	if len(inv.items) == 0 && len(sc.entries) > 0 && sc.emptyConfirm == 0 {
		staleGap := sc.lastErrorCode != "" || (sc.lastInventoryAt != nil && now.Sub(*sc.lastInventoryAt) > 3*s.intervalFor(spec.Source))
		if staleGap {
			sc.emptyConfirm = 1
			sc.lastErrorCode = "inventory_empty_unconfirmed"
			result = "empty_unconfirmed"
			return
		}
	}
	if len(inv.items) == 0 {
		sc.emptyConfirm++
	} else {
		sc.emptyConfirm = 0
	}
	sc.applyInventory(inv, spec.Source, true)
	sc.lastErrorCode = ""
	if spec.Source == kubescape.SourceWCS {
		s.evidenceForbidden = false
	}
}

func (s *Syncer) planJobs(sc *sourceCache, heavy, enrichment bool) []getJob {
	keys := sortedEntryKeys(sc.entries)
	jobs := make([]getJob, 0)
	for _, key := range keys {
		e := sc.entries[key]
		if sc.needsGet(key, e) {
			jobs = append(jobs, getJob{entry: e, heavy: heavy, enrichment: enrichment})
		}
	}
	return jobs
}

func (s *Syncer) executePending(ctx context.Context, spec kubescape.ResourceSpec, sc *sourceCache, jobs []getJob, heavy, enrichment bool, now time.Time) {
	if len(jobs) == 0 {
		return
	}
	ctx, span := telemetry.StartSpan(ctx, "kubescape.sync.fetch",
		attribute.String("kubescape.source", string(spec.Source)),
		attribute.String("kubescape.resource", spec.Resource),
		attribute.Int("kubescape.sync.jobs", len(jobs)),
	)
	result := "ok"
	var errCode string
	loadedCount, failedCount := 0, 0
	defer func() {
		span.SetAttributes(
			attribute.String("kubescape.sync.result", result),
			attribute.Int("kubescape.sync.loaded", loadedCount),
			attribute.Int("kubescape.sync.failed", failedCount),
		)
		telemetry.EndSpan(span, errCode)
	}()
	accessDenied, needsRefresh := s.executeGets(ctx, spec, jobs)
	if accessDenied {
		code := "source_forbidden"
		for _, e := range sc.entries {
			if e.failureCode == "source_unauthorized" {
				code = "source_unauthorized"
				break
			}
		}
		result = "access_denied"
		errCode = code
		sc.lastErrorCode = code
		s.authDenied[spec.Source] = true
		sc.entries = map[string]*entry{}
		sc.inventoryCount = 0
		sc.needed = map[string]bool{}
		if spec.Source == kubescape.SourceWCS {
			s.evidenceForbidden = true
		}
		return
	}
	anyLoaded := false
	for _, job := range jobs {
		e := job.entry
		if e.loaded && e.failureCode == "" && e.loadedFP == e.desiredFP {
			anyLoaded = true
			loadedCount++
			telemetry.AddObject(string(spec.Source), "changed")
			telemetry.AddCacheLookup(string(spec.Source), "loaded")
		} else if e.failureCode != "" {
			failedCount++
			telemetry.IncRejected(string(spec.Source), e.failureCode)
			telemetry.AddCacheLookup(string(spec.Source), "failed")
		}
	}
	if anyLoaded && s.authDenied[spec.Source] {
		s.authDenied[spec.Source] = false
	}
	if needsRefresh {
		// Schedule the targeted re-inventory on the next interval rather than
		// spinning tightly on a persistent mismatch.
		sc.lastAttemptAt = &now
		result = "refresh_required"
	} else if failedCount > 0 {
		result = "partial"
	}
}

func (s *Syncer) currentSummaries() []*domain.SummaryRecord {
	sc := s.sources[kubescape.SourceVMS]
	if sc == nil {
		return nil
	}
	keys := sortedEntryKeys(sc.entries)
	out := make([]*domain.SummaryRecord, 0, len(keys))
	for _, key := range keys {
		e := sc.entries[key]
		if !e.loaded || e.failureCode != "" || e.loadedFP != e.desiredFP {
			continue
		}
		if rec, ok := e.contribution.(*domain.SummaryRecord); ok && rec != nil {
			out = append(out, rec)
		}
	}
	return out
}

func (s *Syncer) currentComplianceSummaries() []*domain.ComplianceSummaryRecord {
	sc := s.sources[kubescape.SourceWCSS]
	if sc == nil {
		return nil
	}
	keys := sortedEntryKeys(sc.entries)
	out := make([]*domain.ComplianceSummaryRecord, 0, len(keys))
	for _, key := range keys {
		e := sc.entries[key]
		if !e.loaded || e.failureCode != "" || e.loadedFP != e.desiredFP {
			continue
		}
		if rec, ok := e.contribution.(*domain.ComplianceSummaryRecord); ok && rec != nil {
			out = append(out, rec)
		}
	}
	return out
}

func (s *Syncer) planVM(sc *sourceCache) {
	needed := map[string]bool{}
	missing := map[string]bool{}
	byName := map[string]string{}
	byDigest := map[string][]string{}
	for key, e := range sc.entries {
		byName[e.meta.Namespace+"/"+e.meta.Name] = key
		img := metaAnnotation(e.meta, "image-id")
		if _, dg, _, ok := domain.ParseDigest(img); ok {
			byDigest[dg] = append(byDigest[dg], key)
		}
	}
	for dg := range byDigest {
		sort.Strings(byDigest[dg])
	}
	operatorNS := s.profile.KubescapeNamespace
	summaries := s.currentSummaries()
	for _, sum := range summaries {
		if !sum.SpecValid || sum.ParseIssue != "" {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(sum.Status))
		if status == "unsupported-schema" || strings.Contains(status, "unsupported") ||
			status == "failed" || status == "error" || status == "invalid" ||
			status == "pending" || status == "in-progress" || status == "inprogress" || status == "scanning" {
			continue
		}
		resolve := func(ref domain.Reference) {
			if ref.Empty() || strings.TrimSpace(ref.Name) == "" {
				return
			}
			if _, ok := domain.ValidReportReferenceKind(ref.Kind); !ok {
				return
			}
			ns := strings.TrimSpace(ref.Namespace)
			if ns == "" {
				ns = sum.StorageNamespace
			}
			if key, ok := byName[ns+"/"+ref.Name]; ok {
				needed[key] = true
				return
			}
			if operatorNS != "" && ns != operatorNS {
				if key, ok := byName[operatorNS+"/"+ref.Name]; ok {
					needed[key] = true
					return
				}
			}
			missing[ns+"/"+ref.Name] = true
		}
		resolve(sum.RefAll)
		resolve(sum.RefRelevant)

		if sum.RefAll.Empty() {
			_, dg, _, ok := domain.ParseDigest(sum.ImageIDAnnotation)
			if ok {
				platform := strings.ToLower(strings.TrimSpace(sum.Platform))
				matched := 0
				for _, key := range byDigest[dg] {
					e := sc.entries[key]
					if e == nil {
						continue
					}
					vmPlatform := strings.ToLower(strings.TrimSpace(metaAnnotation(e.meta, "resolved-platform")))
					if platform != "" && vmPlatform != "" && platform != vmPlatform {
						continue
					}
					needed[key] = true
					matched++
				}
				if matched == 0 {
					// A unique digest report may appear later; count the gap.
					missing["digest:"+dg] = true
				}
			}
		}
	}
	sc.needed = needed
	s.missingVMRefs = missing
}

func targetLookupKey(apiGroup, kind, namespace, name string) string {
	return strings.ToLower(strings.TrimSpace(apiGroup)) + "|" + domain.NormalizeKind(kind) + "|" + strings.TrimSpace(namespace) + "|" + strings.TrimSpace(name)
}

func (s *Syncer) allowedTarget(namespace string, clusterScoped bool) bool {
	if clusterScoped {
		for _, b := range s.profile.Bindings {
			if b.ClusterScoped || b.Unrestricted {
				return true
			}
		}
		return false
	}
	return s.profile.NamespaceCeilingAllows(namespace)
}

func (s *Syncer) planWCS(sc *sourceCache) {
	needed := map[string]bool{}
	failedTargets := map[string]bool{}
	for _, sum := range s.currentComplianceSummaries() {
		if !sum.SpecValid || sum.ParseIssue != "" {
			continue
		}
		hasFail := false
		for _, ctrl := range sum.Controls {
			if domain.NormalizeEvaluationResult(ctrl.Status) == domain.EvaluationFailed {
				hasFail = true
				break
			}
		}
		if !hasFail {
			continue
		}
		kind := domain.NormalizeKind(sum.TargetKind)
		name := strings.TrimSpace(sum.TargetName)
		if kind == "" || name == "" {
			continue
		}
		clusterScoped := domain.IsClusterScopedKind(kind)
		ns := strings.TrimSpace(sum.TargetNamespace)
		if clusterScoped {
			ns = ""
		} else if ns == "" {
			continue
		}
		if !s.allowedTarget(ns, clusterScoped) {
			continue
		}
		failedTargets[targetLookupKey(sum.TargetAPIGroup, kind, ns, name)] = true
	}
	for key, e := range sc.entries {
		kind := domain.NormalizeKind(metaLabel(e.meta, "workload-kind"))
		name := metaLabel(e.meta, "workload-name")
		if kind == "" || name == "" {
			continue
		}
		clusterScoped := domain.IsClusterScopedKind(kind)
		ns := metaLabel(e.meta, "workload-namespace")
		if clusterScoped {
			ns = ""
		}
		if !s.allowedTarget(ns, clusterScoped) {
			continue
		}
		if failedTargets[targetLookupKey(metaLabel(e.meta, "workload-api-group"), kind, ns, name)] {
			needed[key] = true
		}
	}
	sc.needed = needed
}

func (s *Syncer) requiredInventoryOK(src kubescape.Source) bool {
	if s.discoveryDeny || s.authDenied[src] || !s.sourceDiscovered(src) {
		return false
	}
	sc := s.sources[src]
	if sc == nil || sc.lastInventoryAt == nil || sc.lastErrorCode != "" {
		return false
	}
	return true
}

func (s *Syncer) computeDomainHealth(now time.Time, attempts map[string]time.Time) {
	// Completeness for publication freshness.
	vms := s.sources[kubescape.SourceVMS]
	vm := s.sources[kubescape.SourceVM]
	wcss := s.sources[kubescape.SourceWCSS]
	vulnComplete := s.requiredInventoryOK(kubescape.SourceVMS) && s.requiredInventoryOK(kubescape.SourceVM) &&
		vms != nil && vm != nil && vms.pendingCount() == 0 && vm.pendingCount() == 0 && len(s.missingVMRefs) == 0
	compComplete := s.requiredInventoryOK(kubescape.SourceWCSS) && wcss != nil && wcss.pendingCount() == 0

	vulnProblem := s.discoveryDeny || s.authDenied[kubescape.SourceVMS] || s.authDenied[kubescape.SourceVM] ||
		!s.requiredInventoryOK(kubescape.SourceVMS) || !s.requiredInventoryOK(kubescape.SourceVM)
	compProblem := s.discoveryDeny || s.authDenied[kubescape.SourceWCSS] || !s.requiredInventoryOK(kubescape.SourceWCSS)

	// Watchdog for a source that has not completed a successful inventory in
	// three intervals while waiting for recovery.
	if vms != nil && vms.lastInventoryAt != nil && now.Sub(*vms.lastInventoryAt) > 3*s.intervalFor(kubescape.SourceVMS) {
		vulnProblem = true
	}
	if vm != nil && vm.lastInventoryAt != nil && now.Sub(*vm.lastInventoryAt) > 3*s.intervalFor(kubescape.SourceVM) {
		vulnProblem = true
	}
	if wcss != nil && wcss.lastInventoryAt != nil && now.Sub(*wcss.lastInventoryAt) > 3*s.intervalFor(kubescape.SourceWCSS) {
		compProblem = true
	}

	// Track last known good inventory time (earliest required source time).
	minTime := func(a, b *time.Time) *time.Time {
		if a == nil || b == nil {
			return nil
		}
		if a.Before(*b) {
			return store.CopyTime(a)
		}
		return store.CopyTime(b)
	}
	if vms != nil && vm != nil {
		s.lastGoodInventory[domainVuln] = minTime(vms.lastInventoryAt, vm.lastInventoryAt)
	}
	if wcss != nil {
		s.lastGoodInventory[domainComp] = store.CopyTime(wcss.lastInventoryAt)
	}

	// Advance last successful sync only when the domain was active in this
	// pass and the required inventory and primary data are complete.
	if vulnComplete {
		if _, ok := attempts[domainVuln]; ok {
			t := now
			s.lastSync[domainVuln] = &t
		}
	}
	if compComplete {
		if _, ok := attempts[domainComp]; ok {
			t := now
			s.lastSync[domainComp] = &t
		}
	}

	s.domainUnavailable[domainVuln] = vulnProblem
	s.domainUnavailable[domainComp] = compProblem
	s.domainStale[domainVuln] = vulnProblem
	s.domainStale[domainComp] = compProblem
}

func (s *Syncer) buildAndPublish(ctx context.Context, now time.Time, attempts map[string]time.Time, haveCache bool) {
	ctx, publishSpan := telemetry.StartSpan(ctx, "kubescape.sync.publish")
	defer telemetry.EndSpan(publishSpan, "")
	// Vulnerability snapshot.
	vStart := time.Now()
	_, vulnSpan := telemetry.StartSpan(ctx, "kubescape.sync.snapshot",
		attribute.String("kubescape.domain", domainVuln),
	)
	vulnSnap, vulnWarnings, vulnGaps, vulnPartial := s.buildVulnerabilitySnapshot(attempts[domainVuln], now)
	if vulnSnap != nil {
		vulnSpan.SetAttributes(
			attribute.Int("kubescape.sync.observations", len(vulnSnap.Data.Observations)),
			attribute.Bool("kubescape.sync.partial", vulnSnap.Partial),
		)
	}
	telemetry.EndSpan(vulnSpan, "")
	telemetry.ObserveSnapshot(domainVuln, vStart)
	cStart := time.Now()
	_, compSpan := telemetry.StartSpan(ctx, "kubescape.sync.snapshot",
		attribute.String("kubescape.domain", domainComp),
	)
	compSnap, compWarnings, compGaps, compPartial := s.buildComplianceSnapshot(attempts[domainComp], now)
	if compSnap != nil {
		compSpan.SetAttributes(
			attribute.Int("kubescape.sync.evaluations", len(compSnap.Data.Evaluations)),
			attribute.Int("kubescape.sync.resources", len(compSnap.Data.Resources)),
			attribute.Bool("kubescape.sync.partial", compSnap.Partial),
		)
	}
	telemetry.EndSpan(compSpan, "")
	telemetry.ObserveSnapshot(domainComp, cStart)
	if vulnSnap != nil {
		s.store.PublishVulnerabilities(vulnSnap)
		s.published[domainVuln] = true
		s.domainWarnings[domainVuln] = vulnWarnings
		s.domainGaps[domainVuln] = vulnGaps
		_ = vulnPartial
	}
	if compSnap != nil {
		s.store.PublishCompliance(compSnap)
		s.published[domainComp] = true
		s.domainWarnings[domainComp] = compWarnings
		s.domainGaps[domainComp] = compGaps
		_ = compPartial
	}
	s.orphanReports = 0
	s.unattributedRecords = 0
	if vulnSnap != nil {
		s.orphanReports = vulnSnap.Data.OrphanReportCount
		s.unattributedRecords += len(vulnSnap.Data.Unattributed)
	}
	if compSnap != nil {
		s.unattributedRecords += compSnap.Data.Unattributed + compSnap.Data.Quarantined
	}
	// Publish operational state after snapshots exist.
	s.publishOps(now)
	// Keep domain warnings/maps accessible to tests and status.
	_ = haveCache
}

func countPtr(n int) *int { return &n }

func (s *Syncer) buildVulnerabilitySnapshot(attempt time.Time, now time.Time) (*store.VulnerabilitySnapshot, []store.Warning, []store.ScopeGap, bool) {
	vms := s.sources[kubescape.SourceVMS]
	vm := s.sources[kubescape.SourceVM]
	var summaries []domain.SummaryRecord
	var gaps []store.ScopeGap
	partial := false

	if vms != nil {
		for _, key := range sortedEntryKeys(vms.entries) {
			e := vms.entries[key]
			if e.loaded && e.failureCode == "" && e.loadedFP == e.desiredFP {
				if rec, ok := e.contribution.(*domain.SummaryRecord); ok && rec != nil {
					summaries = append(summaries, *rec)
					continue
				}
			}
			partial = true
			placeholder := kubescape.SummaryFromMetadata(e.meta)
			placeholder.SpecValid = false
			code := e.failureCode
			if code == "" {
				code = "summary_fetch_failed"
			}
			placeholder.ParseIssue = code
			summaries = append(summaries, *placeholder)
			gaps = appendGapForLabels(gaps, placeholder.TargetNamespace, domain.IsClusterScopedKind(placeholder.TargetKind), placeholder.TargetKind, placeholder.TargetName)
		}
	}
	reportMetas := map[string]domain.ReportMetaRecord{}
	reports := map[string]domain.ImageReportRecord{}
	reportErrors := map[string]string{}
	if vm != nil {
		for _, key := range sortedEntryKeys(vm.entries) {
			e := vm.entries[key]
			if e.loaded && e.failureCode == "" && e.loadedFP == e.desiredFP {
				if rec, ok := e.contribution.(*domain.ImageReportRecord); ok && rec != nil {
					cp := *rec
					reports[rec.Meta.Key] = cp
					reportMetas[rec.Meta.Key] = rec.Meta
					continue
				}
			}
			meta := kubescape.ReportMetaFromMetadata(e.meta)
			reportMetas[meta.Key] = meta
			code := e.failureCode
			if code == "" {
				code = "report_not_loaded"
			}
			reportErrors[meta.Key] = code
			if vm.needed == nil || vm.needed[key] {
				partial = true
			}
		}
	}
	// Missing references are gaps too.
	if len(s.missingVMRefs) > 0 {
		partial = true
		for ref := range s.missingVMRefs {
			if strings.HasPrefix(ref, "digest:") {
				gaps = appendGap(gaps, "", false, true)
			} else {
				// Reference namespace is the part before '/'. A missing report
				// cannot be tied to a target safely; keep it operator-visible.
				gaps = appendGap(gaps, "", false, true)
			}
		}
	}
	data := domain.BuildVulnerabilitySnapshot(domain.VulnerabilityInput{
		ClusterID:         s.profile.ClusterID,
		OperatorNamespace: s.profile.KubescapeNamespace,
		Summaries:         summaries,
		ReportsMeta:       reportMetas,
		Reports:           reports,
		ReportErrors:      reportErrors,
	})
	for _, obs := range data.Observations {
		if obs.Outcome != domain.OutcomeAnalyzed && obs.Outcome != domain.OutcomeUnsupported {
			partial = true
			gaps = appendGapForLabels(gaps, obs.Target.Namespace, obs.Target.ClusterScoped, obs.Target.Kind, obs.Target.Name)
		}
	}
	for range data.Unattributed {
		gaps = appendGap(gaps, "", false, true)
		partial = true
	}

	warnings := make([]store.Warning, 0, 8)
	if s.discoveryDeny {
		warnings = append(warnings, store.Warning{Code: "source_access_denied", Message: "Kubescape Storage denied access.", Global: true})
	} else if s.discoveryErr != "" {
		warnings = append(warnings, store.Warning{Code: "source_unavailable", Message: "Kubescape Storage is temporarily unavailable.", Global: true})
	}
	for _, src := range []kubescape.Source{kubescape.SourceVMS, kubescape.SourceVM} {
		sc := s.sources[src]
		if sc != nil && sc.lastErrorCode != "" {
			warnings = append(warnings, store.Warning{Code: sc.lastErrorCode, Message: "A required vulnerability source is not fully synchronized.", Global: true})
		}
	}
	if pending := s.vulnerabilityPending(); pending > 0 {
		warnings = append(warnings, store.Warning{Code: "pending_records", Message: "Some scan records are still pending.", Count: countPtr(pending), Global: true})
	}
	if len(s.missingVMRefs) > 0 {
		warnings = append(warnings, store.Warning{Code: "unresolved_references", Message: "Some referenced image reports are unavailable.", Count: countPtr(len(s.missingVMRefs)), Global: true})
	}
	if data.OmittedMatches > 0 {
		warnings = append(warnings, store.Warning{Code: "omitted_matches", Message: "Some invalid match records were omitted.", Count: countPtr(data.OmittedMatches), Global: true})
	}
	if data.UnknownSeverityCount > 0 {
		warnings = append(warnings, store.Warning{Code: "unknown_severity", Message: "Unrecognized producer severities were normalized to Unknown.", Count: countPtr(data.UnknownSeverityCount), Global: true})
	}
	if partial {
		warnings = append(warnings, store.Warning{Code: "partial_data", Message: "Some visible observations are incomplete or unresolved.", Global: true})
	}
	if len(warnings) > 20 {
		warnings = warnings[:20]
	}
	snap := &store.VulnerabilitySnapshot{
		Data:              data,
		Partial:           partial,
		Warnings:          warnings,
		Gaps:              dedupeGaps(gaps),
		LastSyncAt:        store.CopyTime(s.lastSync[domainVuln]),
		LastSyncAttemptAt: copyAttempt(attempt),
	}
	return snap, warnings, snap.Gaps, partial
}

func (s *Syncer) vulnerabilityPending() int {
	n := len(s.missingVMRefs)
	if vms := s.sources[kubescape.SourceVMS]; vms != nil {
		n += vms.pendingCount()
	}
	if vm := s.sources[kubescape.SourceVM]; vm != nil {
		n += vm.pendingCount()
	}
	return n
}

func (s *Syncer) compliancePending() int {
	n := 0
	if wcss := s.sources[kubescape.SourceWCSS]; wcss != nil {
		n += wcss.pendingCount()
	}
	if s.profile.EvidenceMode == policy.EvidenceModeSanitized {
		if wcs := s.sources[kubescape.SourceWCS]; wcs != nil {
			n += wcs.pendingCount()
		}
	}
	return n
}

func (s *Syncer) buildComplianceSnapshot(attempt time.Time, now time.Time) (*store.ComplianceSnapshot, []store.Warning, []store.ScopeGap, bool) {
	wcss := s.sources[kubescape.SourceWCSS]
	wcs := s.sources[kubescape.SourceWCS]
	var summaries []domain.ComplianceSummaryRecord
	var evidence []domain.EvidenceScanRecord
	var gaps []store.ScopeGap
	partial := false

	if wcss != nil {
		for _, key := range sortedEntryKeys(wcss.entries) {
			e := wcss.entries[key]
			if e.loaded && e.failureCode == "" && e.loadedFP == e.desiredFP {
				if rec, ok := e.contribution.(*domain.ComplianceSummaryRecord); ok && rec != nil {
					summaries = append(summaries, *rec)
					continue
				}
			}
			partial = true
			placeholder := kubescape.ComplianceSummaryFromMetadata(e.meta)
			placeholder.SpecValid = false
			code := e.failureCode
			if code == "" {
				code = "compliance_fetch_failed"
			}
			placeholder.ParseIssue = code
			summaries = append(summaries, *placeholder)
			gaps = appendGapForLabels(gaps, placeholder.TargetNamespace, domain.IsClusterScopedKind(placeholder.TargetKind), placeholder.TargetKind, placeholder.TargetName)
		}
	}
	evidenceDisabled := s.profile.EvidenceMode == policy.EvidenceModeDisabled
	evidenceForbidden := s.evidenceForbidden || s.authDenied[kubescape.SourceWCS]
	evidenceUnavailable := !evidenceDisabled && (s.evidenceUnavailable || !s.sourceDiscovered(kubescape.SourceWCS))
	if !evidenceDisabled && wcs != nil && !evidenceForbidden {
		for _, key := range sortedEntryKeys(wcs.entries) {
			e := wcs.entries[key]
			needed := wcs.needed == nil || wcs.needed[key]
			current := e.loaded && e.failureCode == "" && e.loadedFP == e.desiredFP
			if !needed && !current {
				continue
			}
			if current {
				if rec, ok := e.contribution.(*domain.EvidenceScanRecord); ok && rec != nil {
					evidence = append(evidence, *rec)
					continue
				}
			}
			placeholder := kubescape.EvidenceScanFromMetadata(e.meta)
			placeholder.SpecValid = false
			code := e.failureCode
			if code == "" {
				code = "evidence_not_loaded"
			}
			placeholder.ParseIssue = code
			evidence = append(evidence, *placeholder)
		}
	}
	data := domain.BuildComplianceSnapshot(domain.ComplianceInput{
		ClusterID:           s.profile.ClusterID,
		Summaries:           summaries,
		EvidenceScans:       evidence,
		EvidenceDisabled:    evidenceDisabled,
		EvidenceForbidden:   evidenceForbidden,
		EvidenceUnavailable: evidenceUnavailable,
		Catalog:             catalogView(s.catalog),
	})
	for _, summary := range summaries {
		if !summary.SpecValid {
			gaps = appendGapForLabels(gaps, summary.TargetNamespace, domain.IsClusterScopedKind(summary.TargetKind), summary.TargetKind, summary.TargetName)
			partial = true
		}
	}
	for range data.UnknownControls {
		// Unknown controls are catalog gaps, not partial transport gaps.
	}
	if data.Quarantined > 0 {
		partial = true
	}
	if data.Unattributed > 0 {
		partial = true
		gaps = appendGap(gaps, "", false, true)
	}
	if !evidenceDisabled && (evidenceForbidden || evidenceUnavailable) {
		// Optional loss of evidence is a warning, not a reduction in measured
		// evaluations. It still shows a partial warning to make the gap clear.
		partial = true
	}

	warnings := make([]store.Warning, 0, 10)
	if s.discoveryDeny {
		warnings = append(warnings, store.Warning{Code: "source_access_denied", Message: "Kubescape Storage denied access.", Global: true})
	} else if s.discoveryErr != "" {
		warnings = append(warnings, store.Warning{Code: "source_unavailable", Message: "Kubescape Storage is temporarily unavailable.", Global: true})
	}
	if wcss != nil && wcss.lastErrorCode != "" {
		warnings = append(warnings, store.Warning{Code: wcss.lastErrorCode, Message: "The required compliance source is not fully synchronized.", Global: true})
	}
	if pending := s.compliancePending(); pending > 0 {
		warnings = append(warnings, store.Warning{Code: "pending_records", Message: "Some compliance records are still pending.", Count: countPtr(pending), Global: true})
	}
	if evidenceDisabled {
		// Disabled is a configured state, not a warning.
	} else if evidenceForbidden {
		warnings = append(warnings, store.Warning{Code: "evidence_unavailable", Message: "Optional configuration evidence is unavailable.", Global: true})
	} else if evidenceUnavailable {
		warnings = append(warnings, store.Warning{Code: "evidence_unavailable", Message: "Optional configuration evidence is pending or unavailable.", Global: true})
	}
	if data.Quarantined > 0 {
		warnings = append(warnings, store.Warning{Code: "quarantined_records", Message: "Some compliance records could not be attributed safely.", Count: countPtr(data.Quarantined), Global: true})
	}
	if partial {
		warnings = append(warnings, store.Warning{Code: "partial_data", Message: "Some visible compliance evidence is incomplete.", Global: true})
	}
	if len(warnings) > 20 {
		warnings = warnings[:20]
	}
	snap := &store.ComplianceSnapshot{
		Data:              data,
		Partial:           partial,
		Warnings:          warnings,
		Gaps:              dedupeGaps(gaps),
		LastSyncAt:        store.CopyTime(s.lastSync[domainComp]),
		LastSyncAttemptAt: copyAttempt(attempt),
	}
	return snap, warnings, snap.Gaps, partial
}

func copyAttempt(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func appendGapForLabels(gaps []store.ScopeGap, namespace string, clusterScoped bool, kind, name string) []store.ScopeGap {
	ns := strings.TrimSpace(namespace)
	if strings.TrimSpace(name) == "" && ns == "" && kind == "" {
		return appendGap(gaps, "", false, true)
	}
	if clusterScoped {
		return appendGap(gaps, "", true, false)
	}
	if ns == "" {
		return appendGap(gaps, "", false, true)
	}
	return appendGap(gaps, ns, false, false)
}

func appendGap(gaps []store.ScopeGap, namespace string, clusterScoped, global bool) []store.ScopeGap {
	g := store.ScopeGap{Namespace: namespace, ClusterScoped: clusterScoped, Global: global}
	for _, existing := range gaps {
		if existing == g {
			return gaps
		}
	}
	return append(gaps, g)
}

func dedupeGaps(in []store.ScopeGap) []store.ScopeGap {
	out := make([]store.ScopeGap, 0, len(in))
	for _, g := range in {
		out = appendGap(out, g.Namespace, g.ClusterScoped, g.Global)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Global != out[j].Global {
			return !out[i].Global
		}
		if out[i].ClusterScoped != out[j].ClusterScoped {
			return !out[i].ClusterScoped
		}
		return out[i].Namespace < out[j].Namespace
	})
	return out
}

func (s *Syncer) domainAccessDenied(domainName string) bool {
	if s.discoveryDeny {
		return true
	}
	if domainName == domainVuln {
		return s.authDenied[kubescape.SourceVMS] || s.authDenied[kubescape.SourceVM]
	}
	return s.authDenied[kubescape.SourceWCSS]
}

func (s *Syncer) domainState(domainName string) string {
	if !s.published[domainName] {
		if s.domainAccessDenied(domainName) {
			return string(domain.StateBlocked)
		}
		return string(domain.StateInitializing)
	}
	if s.domainAccessDenied(domainName) {
		return string(domain.StateBlocked)
	}
	if s.domainStale[domainName] {
		return string(domain.StateStale)
	}
	if domainName == domainVuln {
		if snap := s.store.Vulnerabilities(); snap != nil {
			if snap.Partial {
				return string(domain.StatePartial)
			}
			if len(snap.Data.Observations) == 0 {
				return string(domain.StateEmpty)
			}
		}
	} else if snap := s.store.Compliance(); snap != nil {
		if snap.Partial {
			return string(domain.StatePartial)
		}
		if len(snap.Data.Evaluations) == 0 && len(snap.Data.Resources) == 0 {
			return string(domain.StateEmpty)
		}
	}
	return string(domain.StateReady)
}

func (s *Syncer) publishOps(now time.Time) {
	profile := s.profile
	for _, spec := range kubescape.Resources {
		if !s.enabledSource(spec.Source) {
			continue
		}
		if sc := s.sources[spec.Source]; sc != nil {
			telemetry.SetCacheEntries(spec.Resource, len(sc.entries))
			telemetry.SetPending(spec.Resource, "pending", sc.pendingCount())
			if sc.lastInventoryAt != nil {
				age := now.Sub(*sc.lastInventoryAt).Seconds()
				if age < 0 {
					age = 0
				}
				telemetry.SetInventoryAge(spec.Resource, age)
			}
		}
	}
	for _, d := range []string{domainVuln, domainComp} {
		if st := s.lastSync[d]; st != nil {
			telemetry.MarkSyncSuccess(d, *st)
			age := now.Sub(*st).Seconds()
			if age < 0 {
				age = 0
			}
			telemetry.SetContentAge(d, age)
		}
	}
	sources := make([]store.SourceStatus, 0, len(kubescape.Resources))
	for _, spec := range kubescape.Resources {
		sc := s.sources[spec.Source]
		enabled := s.enabledSource(spec.Source)
		versionMode := "verified"
		available := false
		pending := 0
		var errCode *string
		var lastInv *time.Time
		if !enabled {
			versionMode = "disabled"
		} else {
			ds, ok := s.discoverySource(spec.Source)
			available = ok && ds && !s.authDenied[spec.Source] && !s.discoveryDeny
			if sc != nil {
				pending = sc.pendingCount()
				lastInv = store.CopyTime(sc.lastInventoryAt)
				if sc.lastErrorCode != "" {
					c := sc.lastErrorCode
					errCode = &c
				}
			}
			if spec.Source == kubescape.SourceVM {
				pending += len(s.missingVMRefs)
			}
			if s.discoveryDeny && errCode == nil {
				c := "source_forbidden"
				errCode = &c
			}
		}
		sources = append(sources, store.SourceStatus{
			Resource:        spec.Resource,
			Available:       available,
			Required:        spec.Required,
			VersionMode:     versionMode,
			LastInventoryAt: lastInv,
			Pending:         pending,
			ErrorCode:       errCode,
		})
	}
	domains := map[string]store.DomainOps{}
	vulnState := s.domainState(domainVuln)
	compState := s.domainState(domainComp)
	vulnPending := s.vulnerabilityPending()
	compPending := s.compliancePending()
	if !s.domainAccessDenied(domainVuln) {
		domains[domainVuln] = store.DomainOps{
			State:               vulnState,
			Refreshing:          s.refreshing[domainVuln],
			LastSyncAt:          store.CopyTime(s.lastSync[domainVuln]),
			LastSyncAttemptAt:   copyAttempt(s.lastAttempt[domainVuln]),
			Pending:             vulnPending,
			IntervalSeconds:     profile.Sync.VMSIntervalSeconds,
			Warnings:            store.CopyWarnings(s.domainWarnings[domainVuln]),
			Stale:               s.domainStale[domainVuln],
			LastGoodInventoryAt: store.CopyTime(s.lastGoodInventory[domainVuln]),
			AccessDenied:        false,
			Initializing:        !s.published[domainVuln],
			Unavailable:         s.domainUnavailable[domainVuln],
		}
	} else {
		domains[domainVuln] = store.DomainOps{
			State:               vulnState,
			Refreshing:          s.refreshing[domainVuln],
			LastSyncAt:          store.CopyTime(s.lastSync[domainVuln]),
			LastSyncAttemptAt:   copyAttempt(s.lastAttempt[domainVuln]),
			Pending:             vulnPending,
			IntervalSeconds:     profile.Sync.VMSIntervalSeconds,
			Warnings:            store.CopyWarnings(s.domainWarnings[domainVuln]),
			Stale:               false,
			LastGoodInventoryAt: store.CopyTime(s.lastGoodInventory[domainVuln]),
			AccessDenied:        true,
			Initializing:        false,
			Unavailable:         s.domainUnavailable[domainVuln],
		}
	}
	if !s.domainAccessDenied(domainComp) {
		domains[domainComp] = store.DomainOps{
			State:               compState,
			Refreshing:          s.refreshing[domainComp],
			LastSyncAt:          store.CopyTime(s.lastSync[domainComp]),
			LastSyncAttemptAt:   copyAttempt(s.lastAttempt[domainComp]),
			Pending:             compPending,
			IntervalSeconds:     profile.Sync.WCSSIntervalSeconds,
			Warnings:            store.CopyWarnings(s.domainWarnings[domainComp]),
			Stale:               s.domainStale[domainComp],
			LastGoodInventoryAt: store.CopyTime(s.lastGoodInventory[domainComp]),
			AccessDenied:        false,
			Initializing:        !s.published[domainComp],
			Unavailable:         s.domainUnavailable[domainComp],
		}
	} else {
		domains[domainComp] = store.DomainOps{
			State:               compState,
			Refreshing:          s.refreshing[domainComp],
			LastSyncAt:          store.CopyTime(s.lastSync[domainComp]),
			LastSyncAttemptAt:   copyAttempt(s.lastAttempt[domainComp]),
			Pending:             compPending,
			IntervalSeconds:     profile.Sync.WCSSIntervalSeconds,
			Warnings:            store.CopyWarnings(s.domainWarnings[domainComp]),
			Stale:               false,
			LastGoodInventoryAt: store.CopyTime(s.lastGoodInventory[domainComp]),
			AccessDenied:        true,
			Initializing:        false,
			Unavailable:         s.domainUnavailable[domainComp],
		}
	}
	var reachable *bool
	if !s.checkedAt.IsZero() {
		v := s.reachable
		reachable = &v
	}
	var checked *time.Time
	if !s.checkedAt.IsZero() {
		c := s.checkedAt.UTC()
		checked = &c
	}
	clusterName := strings.TrimSpace(profile.DisplayName)
	if clusterName == "" {
		clusterName = profile.ClusterID
	}
	orphans := s.orphanReports
	unattributed := s.unattributedRecords
	ops := &store.Ops{
		ReplicaID:           s.replica,
		ProfileID:           profile.ProfileID,
		ClusterName:         clusterName,
		ConnectionMode:      profile.ConnectionMode,
		OperatorNamespace:   profile.KubescapeNamespace,
		KubernetesVersion:   nil,
		Reachable:           reachable,
		CheckedAt:           checked,
		Sources:             sources,
		Domains:             domains,
		OrphanedReports:     &orphans,
		UnattributedRecords: &unattributed,
	}
	s.store.PublishOps(ops)
}

func (s *Syncer) discoverySource(src kubescape.Source) (bool, bool) {
	if s.discovery == nil {
		return false, false
	}
	ds, ok := s.discovery.Sources[src]
	if !ok || !ds.Present || !ds.ScopeMatches {
		return false, false
	}
	return true, true
}
