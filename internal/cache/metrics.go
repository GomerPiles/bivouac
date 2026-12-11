package cache

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"
)

// Counters counts resolved GET requests and actual response-body bytes written
// to clients, including partial transfers. HEAD, service metadata and opaque
// tunnels are excluded. Bypasses and transfer failures have separate counts.
// GuestFallbacks (archives only) counts accepted guest reports that a download
// was handed its public URL after a failed claim, or started a direct retry
// of a failed local read. A report does not prove an upstream GET followed. It
// is a separate signal from the host's bypasses: one event both sides saw
// appears once in each.
type Counters struct {
	Hits        uint64 `json:"hits"`
	HitBytes    uint64 `json:"hit_bytes"`
	Misses      uint64 `json:"misses"`
	MissBytes   uint64 `json:"miss_bytes"`
	Bypasses    uint64 `json:"bypasses"`
	BypassBytes uint64 `json:"bypass_bytes"`
	Failures    uint64 `json:"failures"`
	// Guest-reported, archives only; see above.
	GuestFallbacks uint64 `json:"guest_fallbacks"`
}

type Summary struct {
	Archives Counters       `json:"archives"`
	Releases Counters       `json:"release_proxy"`
	Images   Counters       `json:"container_images"`
	Uploads  UploadCounters `json:"uploads"`
}

// transferKind selects the counters a transfer adds to.
type transferKind int

const (
	archiveTransfer transferKind = iota
	releaseTransfer              // Release proxy, including its uncached forwards.
	imageTransfer                // Container registry hosts.
)

type cacheOutcome int

const (
	cacheHit cacheOutcome = iota
	cacheMiss
	cacheBypass
	cacheFailure
)

func (c *Counters) add(outcome cacheOutcome, bytes int64, failed bool) {
	n := uint64(max(bytes, 0))
	switch outcome {
	case cacheHit:
		c.Hits++
		c.HitBytes += n
	case cacheMiss:
		c.Misses++
		c.MissBytes += n
	case cacheBypass:
		c.Bypasses++
		c.BypassBytes += n
	}
	if failed || outcome == cacheFailure {
		c.Failures++
	}
}

func (s *Summary) add(kind transferKind, outcome cacheOutcome, n int64, failed bool) {
	switch kind {
	case releaseTransfer:
		s.Releases.add(outcome, n, failed)
	case imageTransfer:
		s.Images.add(outcome, n, failed)
	default:
		s.Archives.add(outcome, n, failed)
	}
}

func (s *Service) recordTransfer(token string, kind transferKind, outcome cacheOutcome, n int64, failed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.summary.add(kind, outcome, n, failed)
	if g, ok := s.grants[token]; ok {
		g.summary.add(kind, outcome, n, failed)
		s.grants[token] = g
	}
}

// Snapshot returns numeric session totals, never cache keys or capabilities.
func (s *Service) Snapshot() Summary { s.mu.Lock(); defer s.mu.Unlock(); return s.summary }

func logCounters(log *slog.Logger, scope, kind string, c Counters) {
	log.Info("cache summary", "scope", scope, "kind", kind, "hits", c.Hits, "hit_bytes", c.HitBytes, "misses", c.Misses, "miss_bytes", c.MissBytes, "bypasses", c.Bypasses, "bypass_bytes", c.BypassBytes, "transfer_failures", c.Failures, "guest_fallbacks", c.GuestFallbacks)
}

// LogSummary uses the existing redacted controller sink and bounded fixed kinds.
func (s *Service) LogSummary() {
	snapshot := s.Snapshot()
	logCounters(s.log, "controller_session", "archives", snapshot.Archives)
	logCounters(s.log, "controller_session", "release_proxy", snapshot.Releases)
	if s.images {
		logCounters(s.log, "controller_session", "container_images", snapshot.Images)
	}
	if u := snapshot.Uploads; s.storing.Load() {
		s.log.Info("cache upload summary", "scope", "controller_session", "relayed", u.Relayed, "stored", u.Stored, "stored_bytes", u.StoredBytes, "skipped", u.Skipped, "fallbacks", u.Fallbacks)
	}
	d := s.store.Diagnostics()
	objects, used, reserved := s.store.Stats()
	s.log.Info("cache store summary", "objects", objects, "stored_bytes", used, "reserved_bytes", reserved, "evictions", d.Evictions, "evicted_bytes", d.EvictedBytes, "evicted_unread", d.EvictedUnread, "evicted_unread_bytes", d.EvictedUnreadBytes, "invalidations", d.Invalidations, "startup_discarded_files", d.StartupDiscardedFiles)
}

func (s *Service) serveMetrics(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	g, ok := s.grants[token]
	s.mu.Unlock()
	if !ok || time.Now().After(g.expires) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(g.summary)
}

// transferWriter preserves response headers/status while measuring only body
// bytes accepted by the underlying writer; ServeContent still owns range logic.
type transferWriter struct {
	http.ResponseWriter
	bytes  int64
	failed bool
	status int
	reason string
}

func (w *transferWriter) WriteHeader(status int) {
	w.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *transferWriter) Write(data []byte) (int, error) {
	n, err := w.ResponseWriter.Write(data)
	w.bytes += int64(n)
	w.failed = w.failed || err != nil || n != len(data)
	if err != nil || n != len(data) {
		w.reason = deliveryFailure(err)
	}
	return n, err
}

func (w *transferWriter) ReadFrom(input io.Reader) (int64, error) {
	// Preserve the underlying response writer's optimized copy path.
	n, err := io.Copy(w.ResponseWriter, input)
	w.bytes += n
	w.failed = w.failed || err != nil
	if err != nil {
		w.reason = deliveryFailure(err)
	}
	return n, err
}
