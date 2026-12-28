package manager

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
)

// Runs with the manager lifetime. Downloads never take the admission lock.
func (m *Manager) refreshRunners(ctx context.Context) {
	next := map[string]time.Time{}
	for {
		for _, name := range m.o.Config.ProviderNames() {
			store := m.o.Runners[name]
			if store == nil || !m.accepting.Load() || ctx.Err() != nil || time.Now().Before(next[name]) {
				continue
			}
			interval := 6 * time.Hour
			if err := store.Refresh(ctx, m.o.RunnerSource, ""); err != nil {
				if ctx.Err() != nil {
					return
				}
				interval = 30 * time.Minute
				m.o.Log.Warn("runner update failed", "provider", name, "error", err)
			}
			// #nosec G404 -- jitter spreads public API requests across hosts.
			next[name] = time.Now().Add(interval + rand.N(10*time.Minute))
			m.collectRunners(name)
			m.notify()
		}
		if sleep(ctx, 30*time.Second) != nil {
			return
		}
	}
}

func (m *Manager) collectRunners(name string) {
	m.admissionMu.Lock()
	defer m.admissionMu.Unlock()
	for _, inst := range m.o.Store.List() {
		if inst.Provider == name {
			return
		}
	}
	if err := m.o.Runners[name].Collect(); err != nil {
		m.o.Log.Warn("runner archive cleanup failed", "provider", name, "error", err)
	}
}

// A probe consumes normal host capacity but never opens a runner registration.
// Run at most one probe at a time, including across a shared Windows/Linux slot.
func (m *Manager) validatePendingRunner(ctx context.Context) {
	// A fixed idle pool can reclaim a free slot in the same tick.
	if len(m.o.Runners) == 0 || (m.o.Config.GitHub.Demand != config.DemandJIT && time.Now().Before(m.nextProbe)) {
		return
	}
	m.nextProbe = time.Now().Add(5 * time.Second)
	for _, inst := range m.o.Store.List() {
		if inst.RunnerProbe {
			return
		}
	}
	for _, name := range m.o.Config.ProviderNames() {
		store := m.o.Runners[name]
		if store == nil || !m.runtimeActive(name) {
			continue
		}
		candidate, err := store.Candidate()
		if err != nil || candidate.Version == "" {
			continue
		}
		if _, err := m.launchGuest(ctx, name, 0, false, true); err == nil {
			return
		}
	}
}
