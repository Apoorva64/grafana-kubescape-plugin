package query

import (
	"time"

	"github.com/myorg/backend/pkg/policy"
	"github.com/myorg/backend/pkg/store"
)

// Engine serves authorized queries from published in-memory snapshots.
type Engine struct {
	Profile *policy.Profile
	Store   *store.Manager
	// Now can be overridden by deterministic tests.
	Now func() time.Time
}

func New(profile *policy.Profile, mgr *store.Manager) *Engine {
	return &Engine{Profile: profile, Store: mgr}
}

func (e *Engine) now() time.Time {
	if e.Now != nil {
		return e.Now().UTC()
	}
	return time.Now().UTC()
}

func (e *Engine) staleServe() time.Duration {
	secs := 1800
	if e.Profile != nil && e.Profile.Sync.StaleServeSeconds > 0 {
		secs = e.Profile.Sync.StaleServeSeconds
	}
	return time.Duration(secs) * time.Second
}

func (e *Engine) oldScanThreshold() time.Duration {
	secs := 86400
	if e.Profile != nil && e.Profile.Sync.OldScanSeconds > 0 {
		secs = e.Profile.Sync.OldScanSeconds
	}
	return time.Duration(secs) * time.Second
}

func (e *Engine) clusterName() string {
	if e.Profile != nil {
		name := e.Profile.DisplayClusterName("")
		if len([]rune(name)) > 80 {
			name = string([]rune(name)[:80])
		}
		if name != "" {
			return name
		}
	}
	return "cluster"
}
