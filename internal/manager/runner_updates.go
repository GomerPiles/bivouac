package manager

import (
	"context"
	"math/rand/v2"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/runner"
)

// Runs with the manager lifetime. Downloads never take the admission lock.
func (m *Manager) refreshRunners(ctx context.Context) {
	next := map[string]time.Time{}
	var throttle time.Time
	for {
		source := m.o.RunnerSource.Cycle()
		// #nosec G404 -- spread hosts while keeping local metadata checks together.
		cycle := time.Now().Add(rand.N(10 * time.Minute))
		for _, name := range m.o.Config.ProviderNames() {
			store := m.o.Runners[name]
			if store == nil || !m.accepting.Load() || ctx.Err() != nil || time.Now().Before(throttle) || (time.Now().Before(next[name]) && !store.UpdateRequested()) {
				continue
			}
			interval := 6 * time.Hour
			if err := store.Refresh(ctx, source, ""); err != nil {
				if ctx.Err() != nil {
					return
				}
				interval = 30 * time.Minute
				throttle = runner.RetryAfter(err)
				m.o.Log.Warn("runner update failed", "provider", name, "error", err)
			} else if store.ScheduleUnavailable() {
				interval = 30 * time.Minute
			}
			next[name] = cycle.Add(interval)
			if !throttle.IsZero() {
				next[name] = throttle
			}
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
	var inUse []string
	m.mu.Lock()
	for _, r := range m.runs {
		if r.inst.Provider == name && r.archiveSHA256 != "" {
			inUse = append(inUse, r.archiveSHA256)
		}
	}
	m.mu.Unlock()
	if err := m.o.Runners[name].Collect(inUse...); err != nil {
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
