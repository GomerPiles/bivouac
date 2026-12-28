package manager

import (
	"context"
	"time"
)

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
	// Run background image refreshes only when no guests are active so builds
	// never contend with CI jobs for CPU, memory, or disk bandwidth.
	if len(m.o.Store.List()) > 0 {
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
		m.o.Log.Info("starting opt-in baseline auto-refresh", "provider", name, "reason", reason)
		if err := m.o.RefreshImage(ctx, name); err != nil {
			if ctx.Err() != nil {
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
