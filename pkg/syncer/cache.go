package syncer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/myorg/backend/pkg/domain"
	"github.com/myorg/backend/pkg/kubescape"
	"github.com/myorg/backend/pkg/policy"
)

const decoderGeneration = "kubescape-storage-v0.0.451-adapter-1"

type entry struct {
	key            string
	meta           kubescape.ObjectMetadata
	desiredFP      string
	loaded         bool
	loadedFP       string
	loadedUID      string
	loadedRV       string
	contribution   any
	loadedAt       time.Time
	lastVerifiedAt time.Time
	failureCode    string
	failedAt       time.Time
	attempts       int
}

func entryKey(source kubescape.Source, m kubescape.ObjectMetadata) string {
	return string(source) + "|" + m.Namespace + "/" + m.Name
}

type sourceCache struct {
	spec            kubescape.ResourceSpec
	entries         map[string]*entry
	lastInventoryAt *time.Time
	lastAttemptAt   *time.Time
	lastErrorCode   string
	inventoryCount  int
	versionMode     string
	emptyConfirm    int
	// needed restricts pending counts to keys that are currently required
	// work. A nil map means every entry in the source is required.
	needed map[string]bool
}

func newSourceCache(spec kubescape.ResourceSpec) *sourceCache {
	return &sourceCache{spec: spec, entries: map[string]*entry{}, versionMode: "verified"}
}

func (sc *sourceCache) pendingCount() int {
	n := 0
	for key, e := range sc.entries {
		if !e.loaded || e.failureCode != "" {
			if sc.needed == nil || sc.needed[key] {
				n++
			}
		}
	}
	return n
}

func (sc *sourceCache) needsGet(key string, e *entry) bool {
	if e == nil || (e.loaded && e.failureCode == "" && e.loadedFP == e.desiredFP) {
		return false
	}
	return sc.needed == nil || sc.needed[key]
}

func (sc *sourceCache) loadedCount() int {
	n := 0
	for _, e := range sc.entries {
		if e.loaded && e.failureCode == "" {
			n++
		}
	}
	return n
}

type listInventory struct {
	items []kubescape.ListItem
	byKey map[string]kubescape.ListItem
	at    time.Time
}

func (s *Syncer) enumerate(ctx context.Context, spec kubescape.ResourceSpec) (*listInventory, error) {
	restarts := 0
	for {
		byKey := map[string]kubescape.ListItem{}
		var ordered []kubescape.ListItem
		tokens := map[string]bool{}
		total := 0
		var continueTok string
		for {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			page, err := s.client.ListPage(ctx, spec, "", continueTok)
			if err != nil {
				if kubescape.IsGone(err) && restarts < 2 {
					restarts++
					byKey = map[string]kubescape.ListItem{}
					ordered = nil
					tokens = map[string]bool{}
					total = 0
					continueTok = ""
					continue
				}
				return nil, err
			}
			total += len(page.Items)
			if total > s.profile.Limits.MaxObjectsPerSource {
				return nil, &kubescape.APIError{Kind: kubescape.ErrKindTooLarge, Code: "inventory_cardinality_exceeded", Resource: string(spec.Source)}
			}
			for _, it := range page.Items {
				key := entryKey(spec.Source, it.Metadata)
				if prev, ok := byKey[key]; ok {
					if prev.Metadata.UID != it.Metadata.UID || prev.Metadata.RV != it.Metadata.RV {
						return nil, &kubescape.APIError{Kind: kubescape.ErrKindMalformed, Code: "inventory_duplicate_versions", Resource: string(spec.Source)}
					}
					continue
				}
				byKey[key] = it
				ordered = append(ordered, it)
			}
			if page.Continue == "" {
				break
			}
			if tokens[page.Continue] {
				return nil, &kubescape.APIError{Kind: kubescape.ErrKindMalformed, Code: "inventory_continuation_loop", Resource: string(spec.Source)}
			}
			tokens[page.Continue] = true
			continueTok = page.Continue
		}
		sort.SliceStable(ordered, func(i, j int) bool {
			a, b := ordered[i].Metadata, ordered[j].Metadata
			if a.Namespace != b.Namespace {
				return a.Namespace < b.Namespace
			}
			return a.Name < b.Name
		})
		return &listInventory{items: ordered, byKey: byKey, at: s.now().UTC()}, nil
	}
}

func (e *entry) desiredFPFor(m kubescape.ObjectMetadata) string {
	return m.Fingerprint() + "|" + decoderGeneration
}

// applyInventory diffs a complete inventory into the cache without inferring
// deletions from failed walks. Removed keys are dropped only here.
func (sc *sourceCache) applyInventory(inv *listInventory, source kubescape.Source, clearChanged bool) {
	now := inv.at
	seen := make(map[string]bool, len(inv.items))
	for _, it := range inv.items {
		key := entryKey(source, it.Metadata)
		seen[key] = true
		m := it.Metadata
		desired := entryDesiredFP(m)
		e, ok := sc.entries[key]
		if m.DeletedAt != nil {
			if ok {
				e.meta = m
				e.desiredFP = desired
				e.loaded = false
				e.loadedFP = ""
				e.contribution = nil
			}
			continue
		}
		if !ok {
			e = &entry{key: key, meta: m, desiredFP: desired}
			sc.entries[key] = e
			continue
		}
		if e.meta.UID != m.UID || e.meta.RV != m.RV || e.desiredFP != desired {
			e.meta = m
			e.desiredFP = desired
			if clearChanged && (e.loaded || e.loadedFP != "") {
				// A previously valid contribution known to have changed cannot
				// count as current until a verified GET succeeds.
				e.loaded = false
				e.loadedFP = ""
				e.loadedUID = ""
				e.loadedRV = ""
				e.contribution = nil
			}
		} else {
			// Keep the latest metadata labels/annotations for scope diagnostics.
			e.meta = m
		}
	}
	for key := range sc.entries {
		if !seen[key] {
			delete(sc.entries, key)
		}
	}
	sc.inventoryCount = len(inv.items)
	sc.lastInventoryAt = &now
	sc.lastErrorCode = ""
}

func entryDesiredFP(m kubescape.ObjectMetadata) string {
	return m.Fingerprint() + "|" + decoderGeneration
}

type getJob struct {
	entry      *entry
	heavy      bool
	enrichment bool
}

type getOutcome struct {
	obj  *kubescape.Object
	err  error
	code string
}

func (s *Syncer) executeGets(ctx context.Context, spec kubescape.ResourceSpec, jobs []getJob) (accessDenied bool, needsRefresh bool) {
	if len(jobs) == 0 {
		return false, false
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	workers := s.profile.Limits.GETWorkers
	if workers < 1 {
		workers = 1
	}
	if len(jobs) < workers {
		workers = len(jobs)
	}
	jobCh := make(chan getJob)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for job := range jobCh {
				if ctx.Err() != nil {
					return
				}
				out := s.fetchOne(ctx, spec, job)
				mu.Lock()
				e := job.entry
				now := s.now().UTC()
				if out.err == nil {
					e.loaded = true
					e.loadedFP = e.desiredFP
					e.loadedUID = e.meta.UID
					e.loadedRV = e.meta.RV
					e.loadedAt = now
					e.lastVerifiedAt = now
					e.failureCode = ""
					e.failedAt = time.Time{}
					e.contribution = contributionFromObject(out.obj)
				} else {
					// Failed GET never advances the loaded version.
					e.loaded = false
					e.loadedFP = ""
					e.contribution = nil
					e.failureCode = out.code
					e.failedAt = now
					e.attempts++
					if out.code == "source_forbidden" || out.code == "source_unauthorized" {
						accessDenied = true
						cancel()
					}
					if out.code == "source_not_found" || out.code == "object_version_mismatch" || out.code == "source_conflict" || out.code == "source_continuation_expired" {
						needsRefresh = true
					}
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, job := range jobs {
		select {
		case <-ctx.Done():
			break feed
		case jobCh <- job:
		}
	}
	close(jobCh)
	wg.Wait()
	return accessDenied, needsRefresh
}

func (s *Syncer) fetchOne(ctx context.Context, spec kubescape.ResourceSpec, job getJob) getOutcome {
	// Acquire category first so waiting heavy jobs do not hold total slots.
	if job.heavy {
		select {
		case s.heavySem <- struct{}{}:
			defer func() { <-s.heavySem }()
		case <-ctx.Done():
			return getOutcome{err: ctx.Err(), code: "query_timeout"}
		}
	}
	if job.enrichment {
		select {
		case s.enrichSem <- struct{}{}:
			defer func() { <-s.enrichSem }()
		case <-ctx.Done():
			return getOutcome{err: ctx.Err(), code: "query_timeout"}
		}
	}
	select {
	case s.getSem <- struct{}{}:
		defer func() { <-s.getSem }()
	case <-ctx.Done():
		return getOutcome{err: ctx.Err(), code: "query_timeout"}
	}
	e := job.entry
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		obj, err := s.client.GetObject(ctx, spec, e.meta.Namespace, e.meta.Name, e.meta.UID, e.meta.RV)
		if err == nil {
			return getOutcome{obj: obj}
		}
		lastErr = err
		if !kubescape.IsTransient(err) {
			return getOutcome{err: err, code: errorCode(err)}
		}
		if attempt == 2 {
			break
		}
		delay := 150 * time.Millisecond << attempt
		var ae *kubescape.APIError
		if errors.As(err, &ae) && ae.RetryAfter > 0 {
			delay = ae.RetryAfter
		}
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			lastErr = ctx.Err()
			break
		case <-t.C:
		}
		if ctx.Err() != nil {
			break
		}
	}
	return getOutcome{err: lastErr, code: errorCode(lastErr)}
}

func errorCode(err error) string {
	if err == nil {
		return ""
	}
	var ae *kubescape.APIError
	if errors.As(err, &ae) {
		if ae.Code == "response_too_large" {
			return "response_too_large"
		}
		return ae.Code
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "source_timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "request_canceled"
	}
	return "source_unavailable"
}

func contributionFromObject(obj *kubescape.Object) any {
	if obj == nil {
		return nil
	}
	switch obj.Spec.Source {
	case kubescape.SourceVMS:
		return obj.Summary
	case kubescape.SourceVM:
		rep := obj.Report
		rep.Meta = obj.ReportMeta
		return &rep
	case kubescape.SourceWCSS:
		return obj.ComplianceSummary
	case kubescape.SourceWCS:
		return obj.EvidenceScan
	}
	return nil
}

// refsFromSummaries returns report keys referenced by loaded summaries.
func refsFromSummaries(summaries []domain.SummaryRecord, reportEntries map[string]*entry, operatorNS string) (referenced map[string]bool, missing []string) {
	referenced = map[string]bool{}
	byName := map[string]string{}
	for key, e := range reportEntries {
		byName[e.meta.Namespace+"/"+e.meta.Name] = key
	}
	resolve := func(ref domain.Reference, storageNS string) (string, bool) {
		if ref.Name == "" {
			return "", false
		}
		if _, ok := domain.ValidReportReferenceKind(ref.Kind); !ok {
			return "", false
		}
		ns := strings.TrimSpace(ref.Namespace)
		if ns == "" {
			ns = storageNS
		}
		if key, ok := byName[ns+"/"+ref.Name]; ok {
			return key, true
		}
		if operatorNS != "" && ns != operatorNS {
			if key, ok := byName[operatorNS+"/"+ref.Name]; ok {
				return key, true
			}
		}
		return "", false
	}
	for _, s := range summaries {
		for _, ref := range []domain.Reference{s.RefAll, s.RefRelevant} {
			if ref.Empty() || ref.Name == "" {
				continue
			}
			if _, ok := domain.ValidReportReferenceKind(ref.Kind); !ok {
				continue
			}
			key, ok := resolve(ref, s.StorageNamespace)
			if !ok {
				ns := strings.TrimSpace(ref.Namespace)
				if ns == "" {
					ns = s.StorageNamespace
				}
				if _, ok2 := byName[ns+"/"+ref.Name]; !ok2 {
					if operatorNS != "" && ns != operatorNS {
						if _, ok3 := byName[operatorNS+"/"+ref.Name]; !ok3 {
							missing = append(missing, ns+"/"+ref.Name)
						}
					} else {
						missing = append(missing, ns+"/"+ref.Name)
					}
				}
				continue
			}
			referenced[key] = true
		}
	}
	sort.Strings(missing)
	return referenced, missing
}

func canonicalJSONKey(v any) string {
	raw, _ := json.Marshal(v)
	return string(raw)
}

func boundedWarningCount(n int) *int {
	if n < 0 {
		n = 0
	}
	return &n
}

var _ = fmt.Sprintf
var _ = policy.PluginID
