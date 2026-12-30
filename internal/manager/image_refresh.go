package manager

import (
	"context"
	"time"
)

// cancelImageRefresh immediately cancels any in-flight background baseline
// refresh so newly admitted CI jobs or mode transitions (drain/stop/off) take
// priority over background builds.
func (m *Manager) cancelImageRefresh() {
	m.mu.Lock()
	cancel := m.refreshCancel
	m.refreshCancel = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// beginImageRefresh checks acceptance and idle state atomically under
// admissionMu so a background refresh cannot start concurrently with a guest
// admission. It returns a cancellable context that launchGuest and mode
// transitions cancel immediately.
func (m *Manager) beginImageRefresh(parent context.Context) (context.Context, func(), bool) {
	m.admissionMu.Lock()
	defer m.admissionMu.Unlock()
	if !m.accepting.Load() || parent.Err() != nil || len(m.o.Store.List()) > 0 {
		return nil, nil, false
	}
	ctx, cancel := context.WithCancel(parent)
	m.mu.Lock()
	if m.refreshCancel != nil {
		m.mu.Unlock()
		cancel()
		return nil, nil, false
	}
	m.refreshCancel = cancel
	m.mu.Unlock()
	done := func() {
		m.mu.Lock()
		m.refreshCancel = nil
		m.mu.Unlock()
		cancel()
	}
	return ctx, done, true
}

// refreshImages runs opt-in blue/green baseline refreshes for providers with
// image.auto_refresh enabled, only while the host is accepting jobs and idle.
func (m *Manager) refreshImages(ctx context.Context) {
	checkEvery := m.o.ImageCheckInterval
	if checkEvery <= 0 {
		checkEvery = 5 * time.Minute
	}
	retryBackoff := m.o.ImageRetryBackoff
	if retryBackoff <= 0 {
		retryBackoff = 6 * time.Hour
	}
	nextRetry := map[string]time.Time{}
	for {
		m.refreshImagesPass(ctx, nextRetry, retryBackoff)
		if sleep(ctx, checkEvery) != nil {
			return
		}
	}
}

func (m *Manager) refreshImagesPass(ctx context.Context, nextRetry map[string]time.Time, retryBackoff time.Duration) {
	if !m.accepting.Load() || ctx.Err() != nil {
		return
	}
	now := time.Now()
	for _, name := range m.o.Config.ProviderNames() {
		p := m.o.Config.Providers[name]
		if !p.Image.AutoRefresh || now.Before(nextRetry[name]) {
			continue
		}
		due, reason := m.o.ImageNeedsRefresh(name)
		if !due {
			continue
		}
		refreshCtx, done, ok := m.beginImageRefresh(ctx)
		if !ok {
			return
		}
		m.o.Log.Info("starting opt-in baseline auto-refresh", "provider", name, "reason", reason)
		err := m.o.RefreshImage(refreshCtx, name)
		yielded := refreshCtx.Err() != nil
		done()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			// Yielded cleanly to an incoming job or mode transition: retry next idle pass without long backoff.
			if yielded {
				m.o.Log.Info("baseline auto-refresh yielded to incoming work or mode change", "provider", name)
				return
			}
			nextRetry[name] = time.Now().Add(retryBackoff)
			m.o.Log.Warn("baseline auto-refresh failed; retaining current baseline", "provider", name, "error", err)
			continue
		}
		delete(nextRetry, name)
		m.o.Log.Info("baseline auto-refresh complete", "provider", name)
		return
	}
}
