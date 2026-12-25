// Package syncer owns background reconciliation, the writer-only object cache,
// dependency planning and immutable snapshot publication.
package syncer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"hash/fnv"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"github.com/myorg/backend/pkg/catalog"
	"github.com/myorg/backend/pkg/domain"
	"github.com/myorg/backend/pkg/kubescape"
	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/store"
)

const (
	domainVuln = "vulnerabilities"
	domainComp = "compliance"
)

// Syncer reconciles Kubescape Storage objects into published snapshots.
type Syncer struct {
	profile *policy.Profile
	client  *kubescape.Client
	catalog *catalog.Catalog
	store   *store.Manager
	replica string
	now     func() time.Time

	getSem    chan struct{}
	heavySem  chan struct{}
	enrichSem chan struct{}

	// Writer-owned mutable state. Background loop and direct test calls are
	// serialized by passMu.
	passMu  sync.Mutex
	loopMu  sync.Mutex
	stateMu sync.Mutex

	progressActive    atomic.Bool
	progressCompleted atomic.Int64
	progressPending   atomic.Int64
	progressTotal     atomic.Int64
	progressPhase     atomic.Value

	sources       map[kubescape.Source]*sourceCache
	discovery     *kubescape.Discovery
	discoveryAt   time.Time
	discoveryTry  time.Time
	discoveryErr  string
	discoveryDeny bool
	reachable     bool
	checkedAt     time.Time

	authDenied          map[kubescape.Source]bool
	evidenceForbidden   bool
	evidenceUnavailable bool
	missingVMRefs       map[string]bool
	lastAttempt         map[string]time.Time
	lastSync            map[string]*time.Time
	lastGoodInventory   map[string]*time.Time
	refreshing          map[string]bool
	domainUnavailable   map[string]bool
	domainStale         map[string]bool
	domainWarnings      map[string][]store.Warning
	domainGaps          map[string][]store.ScopeGap
	orphanReports       int
	unattributedRecords int
	published           map[string]bool
	snapshotHash        map[string][32]byte

	startOnce   sync.Once
	ctx         context.Context
	cancel      context.CancelFunc
	wg          sync.WaitGroup
	triggerCh   chan struct{}
	running     bool
	queued      bool
	lastTrigger time.Time
}

func randomReplicaID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err == nil {
		return "replica-" + hex.EncodeToString(b[:])
	}
	return "replica-local"
}

// New constructs a syncer. Call Start to begin background reconciliation.
func New(p *policy.Profile, client *kubescape.Client, cat *catalog.Catalog, mgr *store.Manager) (*Syncer, error) {
	if p == nil || client == nil || cat == nil || mgr == nil {
		return nil, errors.New("syncer requires profile, client, catalog and store")
	}
	s := &Syncer{
		profile:           p,
		client:            client,
		catalog:           cat,
		store:             mgr,
		replica:           randomReplicaID(),
		now:               time.Now,
		getSem:            make(chan struct{}, maxInt(1, p.Limits.GETWorkers)),
		heavySem:          make(chan struct{}, maxInt(1, p.Limits.HeavyGETWorkers)),
		enrichSem:         make(chan struct{}, maxInt(1, p.Limits.EnrichmentWorkers)),
		sources:           map[kubescape.Source]*sourceCache{},
		authDenied:        map[kubescape.Source]bool{},
		missingVMRefs:     map[string]bool{},
		lastAttempt:       map[string]time.Time{},
		lastSync:          map[string]*time.Time{},
		lastGoodInventory: map[string]*time.Time{},
		refreshing:        map[string]bool{},
		domainUnavailable: map[string]bool{},
		domainStale:       map[string]bool{},
		domainWarnings:    map[string][]store.Warning{},
		domainGaps:        map[string][]store.ScopeGap{},
		published:         map[string]bool{},
		snapshotHash:      map[string][32]byte{},
		triggerCh:         make(chan struct{}, 1),
	}
	s.progressPhase.Store("idle")
	for _, spec := range kubescape.Resources {
		s.sources[spec.Source] = newSourceCache(spec)
	}
	return s, nil
}

func (s *Syncer) resetProgress(active bool) {
	s.progressCompleted.Store(0)
	s.progressPending.Store(0)
	s.progressTotal.Store(0)
	s.progressActive.Store(active)
	if active {
		s.progressPhase.Store("preparing")
	} else {
		s.progressPhase.Store("idle")
	}
}

func (s *Syncer) addProgressJobs(n int) {
	if n <= 0 || !s.progressActive.Load() {
		return
	}
	s.progressPhase.Store("fetching")
	pending := s.progressPending.Add(int64(n))
	total := s.progressCompleted.Load() + pending
	for {
		previous := s.progressTotal.Load()
		if total <= previous {
			break
		}
		if s.progressTotal.CompareAndSwap(previous, total) {
			break
		}
	}
}

func (s *Syncer) completeProgressJob() {
	if !s.progressActive.Load() {
		return
	}
	if s.progressPending.Add(-1) < 0 {
		s.progressPending.Store(0)
	}
	s.progressCompleted.Add(1)
}

func (s *Syncer) currentProgress() store.SyncProgress {
	active := s.progressActive.Load()
	phase := "idle"
	if raw := s.progressPhase.Load(); raw != nil {
		if value, ok := raw.(string); ok {
			phase = value
		}
	}
	completed := int(s.progressCompleted.Load())
	total := int(s.progressTotal.Load())
	percent := 100
	if active {
		if total > 0 {
			if completed > total {
				completed = total
			}
			percent = completed * 100 / total
			if percent > 99 {
				percent = 99
			}
			if percent < 0 {
				percent = 0
			}
		} else {
			percent = 0
		}
	}
	return store.SyncProgress{
		Active:    active,
		Phase:     phase,
		Completed: completed,
		Total:     total,
		Percent:   percent,
	}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// ReplicaID returns the accepting replica identifier.
func (s *Syncer) ReplicaID() string { return s.replica }

// Start launches background reconciliation using a derived lifetime context.
func (s *Syncer) Start(ctx context.Context) {
	s.startOnce.Do(func() {
		s.ctx, s.cancel = context.WithCancel(ctx)
		s.wg.Add(1)
		go s.loop()
	})
}

// Dispose cancels in-flight work and waits until workers drain or ctx expires.
func (s *Syncer) Dispose(ctx context.Context) {
	if s.cancel != nil {
		s.cancel()
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
	}
}

// TriggerSync coalesces an operator-requested reconciliation. It never
// performs network work inline.
func (s *Syncer) TriggerSync() (accepted bool, coalesced bool, retryAfter int) {
	s.loopMu.Lock()
	defer s.loopMu.Unlock()
	now := s.now()
	if s.running || s.queued {
		if s.queued || s.running {
			s.queued = true
			select {
			case s.triggerCh <- struct{}{}:
			default:
			}
			return true, true, 2
		}
	}
	cooldown := time.Duration(s.profile.Sync.SyncCooldownSeconds) * time.Second
	if !s.lastTrigger.IsZero() && now.Sub(s.lastTrigger) < cooldown {
		remaining := cooldown - now.Sub(s.lastTrigger)
		secs := int((remaining + time.Second - 1) / time.Second)
		if secs < 1 {
			secs = 1
		}
		return false, false, secs
	}
	s.lastTrigger = now
	s.queued = true
	select {
	case s.triggerCh <- struct{}{}:
	default:
	}
	return true, false, 2
}

// ReconcileNow runs one forced pass synchronously. Used by tests and local
// verification tooling; production requests only call TriggerSync.
func (s *Syncer) ReconcileNow(ctx context.Context) {
	s.runPass(ctx, true)
}

func (s *Syncer) intervalFor(src kubescape.Source) time.Duration {
	var secs int
	switch src {
	case kubescape.SourceVMS:
		secs = s.profile.Sync.VMSIntervalSeconds
	case kubescape.SourceVM:
		secs = s.profile.Sync.VMIntervalSeconds
	case kubescape.SourceWCSS:
		secs = s.profile.Sync.WCSSIntervalSeconds
	case kubescape.SourceWCS:
		secs = s.profile.Sync.WCSIntervalSeconds
	default:
		return 0
	}
	if secs <= 0 {
		secs = 120
	}
	return time.Duration(secs) * time.Second
}

func (s *Syncer) jitter(src kubescape.Source, interval time.Duration) time.Duration {
	if interval <= 0 {
		return interval
	}
	h := fnv.New32a()
	_, _ = h.Write([]byte(string(src)))
	switch h.Sum32() % 3 {
	case 0:
		return interval * 9 / 10
	case 1:
		return interval
	default:
		return interval * 11 / 10
	}
}

func (s *Syncer) enabledSource(src kubescape.Source) bool {
	switch src {
	case kubescape.SourceVMS, kubescape.SourceVM, kubescape.SourceWCSS:
		return true
	case kubescape.SourceWCS:
		return s.profile.EvidenceMode == policy.EvidenceModeSanitized
	default:
		return false
	}
}

func (s *Syncer) nextDue(now time.Time) time.Duration {
	discInterval := time.Duration(s.profile.Sync.DiscoveryIntervalSeconds) * time.Second
	if s.discoveryTry.IsZero() {
		return 0
	}
	next := s.discoveryTry.Add(discInterval).Sub(now)
	for _, spec := range kubescape.Resources {
		if !s.enabledSource(spec.Source) {
			continue
		}
		sc := s.sources[spec.Source]
		if sc.lastAttemptAt == nil {
			return 0
		}
		base := s.jitter(spec.Source, s.intervalFor(spec.Source))
		due := sc.lastAttemptAt.Add(base).Sub(now)
		if due < next {
			next = due
		}
		if sc.lastAttemptAt.IsZero() {
			return 0
		}
	}
	if next < 50*time.Millisecond {
		next = 50 * time.Millisecond
	}
	return next
}

func (s *Syncer) loop() {
	defer s.wg.Done()
	ctx := s.ctx
	s.runPass(ctx, false)
	for {
		if ctx.Err() != nil {
			return
		}
		wait := s.nextDue(s.now())
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-s.triggerCh:
			timer.Stop()
			// A trigger while idle runs a forced pass; a trigger queued
			// during an active pass arrives here for the single follow-up.
			s.runPass(ctx, true)
		case <-timer.C:
			s.runPass(ctx, false)
		}
	}
}

func catalogView(c *catalog.Catalog) domain.CatalogView {
	view := domain.CatalogView{
		Revision:    c.Revision,
		Controls:    map[string]domain.ControlDefinition{},
		AllControls: c.AllControlIDs(),
		Frameworks:  make([]domain.FrameworkDefinition, 0, len(c.Frameworks)),
	}
	for _, f := range c.Frameworks {
		names := make(map[string]string, len(f.ControlNames))
		for k, v := range f.ControlNames {
			names[k] = v
		}
		view.Frameworks = append(view.Frameworks, domain.FrameworkDefinition{
			ID: f.ID, Name: f.Name, Controls: append([]string(nil), f.Controls...), ControlNames: names,
		})
	}
	for id, ctl := range c.Controls {
		desc := ctl.LongDescription
		if desc == "" {
			desc = ctl.Description
		}
		view.Controls[id] = domain.ControlDefinition{
			ID:           id,
			Name:         ctl.Name,
			Description:  desc,
			Remediation:  ctl.Remediation,
			References:   append([]string(nil), ctl.References...),
			FrameworkIDs: c.FrameworkIDsForControl(id),
		}
	}
	return view
}

func sortedEntryKeys(m map[string]*entry) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
