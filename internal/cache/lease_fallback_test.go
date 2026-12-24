package cache

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Every lease the host refuses or sees abandoned leaves a controller log line.
// Only the guest knows which archives it fetched from GitHub, so only its
// bounded, fixed-value reports count bypasses: nothing counts twice.
func TestLeaseFallbacksAreLoggedAndCountedOnce(t *testing.T) {
	release, entered := make(chan struct{}), make(chan struct{}, 1)
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stalled":
			entered <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
			}
		case "/refused":
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.Header().Set("ETag", `"immutable"`)
		w.Header().Set("Content-Length", "7")
	}))
	defer backend.Close()
	defer close(release)
	s, b, client := testService(t, backend)
	logs := &syncBuffer{}
	s.log = slog.New(slog.NewJSONHandler(logs, nil))
	if b.ClaimTimeoutMS <= int(leaseUpstreamTimeout/time.Millisecond) {
		t.Fatal("guest claim bound does not outlast the host's upstream check", b.ClaimTimeoutMS)
	}
	post := func(ctx context.Context, path string, body any) (int, error) {
		payload, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, b.URL+path, bytes.NewReader(payload))
		req.Header.Set("Authorization", "Bearer "+b.Token)
		r, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		_ = r.Body.Close()
		return r.StatusCode, nil
	}
	waitLog := func(want string) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for !strings.Contains(logs.String(), want) {
			if time.Now().After(deadline) {
				t.Fatal("missing log", want, logs.String())
			}
			time.Sleep(time.Millisecond)
		}
	}

	// A refusal is logged; the guest that receives it reports the bypass.
	if status, err := post(context.Background(), "/lease", map[string]string{"url": backend.URL + "/refused?sig=synthetic-private"}); err != nil || status != http.StatusBadGateway {
		t.Fatal("refused lease", status, err)
	}
	waitLog(`"msg":"cache lease unavailable","reason":"upstream_status","status":403`)

	// A guest that stops waiting is logged too.
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-entered; cancel() }()
	if _, err := post(ctx, "/lease", map[string]string{"url": backend.URL + "/stalled?sig=synthetic-private"}); err == nil {
		t.Fatal("stalled lease answered")
	}
	waitLog(`"msg":"cache lease abandoned by guest","guest":"guest","stage":"upstream"`)
	waitSummary(t, s, Summary{})
	if status, err := post(context.Background(), "/fallback", map[string]string{"kind": "lease", "reason": "timeout"}); err != nil || status != http.StatusNoContent {
		t.Fatal("fallback report", status, err)
	}
	waitLog(`"msg":"cache lease bypassed by guest","guest":"guest","reason":"timeout"`)
	waitSummary(t, s, Summary{Archives: Counters{GuestFallbacks: 1}})
	if status, err := post(context.Background(), "/fallback", map[string]string{"kind": "upload", "reason": "transport"}); err != nil || status != http.StatusNoContent {
		t.Fatal("upload fallback report", status, err)
	}
	waitLog(`"msg":"cache upload claim bypassed by guest","guest":"guest","reason":"transport"`)
	waitSummary(t, s, Summary{Archives: Counters{GuestFallbacks: 1}})

	// A failed read names its stage, cause and object, but only the guest's own.
	own := makeLease(t, b, client, backend.URL+"/archive?sig=synthetic-private")
	id := own[strings.LastIndex(own, "/")+1:]
	detail := map[string]any{"kind": "upload", "reason": "read", "stage": "tls", "cause": "ECONNRESET", "elapsed_ms": 12, "lease": id}
	if status, err := post(context.Background(), "/fallback", detail); err != nil || status != http.StatusNoContent {
		t.Fatal("detailed report", status, err)
	}
	s.mu.Lock()
	label := s.store.label(s.leases[id].key)
	l := s.leases[id]
	l.token = "another-guest"
	s.leases[id] = l
	s.mu.Unlock()
	waitLog(`"reason":"read","stage":"tls","cause":"ECONNRESET","elapsed_ms":12,"object":"` + label + `","bytes":7}`)
	detail["cause"], detail["stage"], detail["status"] = "status", "body", 403
	if status, err := post(context.Background(), "/fallback", detail); err != nil || status != http.StatusNoContent {
		t.Fatal("detailed report", status, err)
	}
	waitLog(`"reason":"read","stage":"body","cause":"status","elapsed_ms":12,"status":403}`)

	// Requests the host cannot lease are logged refusals.
	if status, err := post(context.Background(), "/lease", map[string]string{"url": "https://elsewhere.example/archive?sig=synthetic-private"}); err != nil || status != http.StatusBadRequest {
		t.Fatal("unsupported lease", status, err)
	}
	waitLog(`"msg":"cache lease unavailable","reason":"unsupported_upstream"`)
	waitSummary(t, s, Summary{Archives: Counters{GuestFallbacks: 1}})

	// Reports carry only fixed values from an authorized guest, in origin
	// form, and are bounded.
	for _, reason := range []string{"response", "unmapped", "refused", "read"} {
		if status, _ := post(context.Background(), "/fallback", map[string]string{"kind": "lease", "reason": reason}); status != http.StatusNoContent {
			t.Fatal("fixed reason refused", reason, status)
		}
	}
	waitSummary(t, s, Summary{Archives: Counters{GuestFallbacks: 5}})
	absolute := httptest.NewRequest(http.MethodPost, "https://example.test/fallback", strings.NewReader(`{"kind":"lease","reason":"timeout"}`))
	absolute.Header.Set("Authorization", "Bearer "+b.Token)
	recorder := httptest.NewRecorder()
	s.ServeHTTP(recorder, absolute)
	if recorder.Code != http.StatusNotFound {
		t.Fatal("absolute-form report accepted", recorder.Code)
	}
	for _, body := range []any{
		map[string]string{"kind": "lease", "reason": "anything else"},
		map[string]string{"kind": "object", "reason": "timeout"},
		map[string]string{"kind": "lease", "reason": "timeout", "detail": "x"},
		map[string]string{"kind": "lease", "reason": "read", "cause": "synthetic-private"},
		map[string]string{"kind": "lease", "reason": "read", "stage": "synthetic-private"},
		map[string]any{"kind": "lease", "reason": "read", "elapsed_ms": -1},
	} {
		if status, err := post(context.Background(), "/fallback", body); err != nil || status != http.StatusBadRequest {
			t.Fatal("free-form report accepted", body, status, err)
		}
	}
	for range maxFallbackReports - 8 {
		if status, _ := post(context.Background(), "/fallback", map[string]string{"kind": "lease", "reason": "timeout"}); status != http.StatusNoContent {
			t.Fatal("report within bound refused", status)
		}
	}
	if status, _ := post(context.Background(), "/fallback", map[string]string{"kind": "lease", "reason": "timeout"}); status != http.StatusTooManyRequests {
		t.Fatal("report bound not enforced", status)
	}
	waitSummary(t, s, Summary{Archives: Counters{GuestFallbacks: maxFallbackReports - 3}})
	// A lease that expires before its read is logged; the preload reports it.
	local := makeLease(t, b, client, backend.URL+"/archive?sig=synthetic-private")
	s.mu.Lock()
	for id, l := range s.leases {
		l.expires = time.Now().Add(-time.Second)
		s.leases[id] = l
	}
	s.mu.Unlock()
	if r, err := client.Get(local); err != nil || r.StatusCode != http.StatusForbidden {
		t.Fatal("expired lease read", err)
	} else {
		_ = r.Body.Close()
	}
	waitLog(`"msg":"cache lease expired before read","guest":"guest"`)
	waitSummary(t, s, Summary{Archives: Counters{GuestFallbacks: maxFallbackReports - 3}})
	s.Revoke("guest")
	if status, _ := post(context.Background(), "/fallback", map[string]string{"kind": "lease", "reason": "timeout"}); status != http.StatusUnauthorized {
		t.Fatal("revoked guest reported", status)
	}
	if strings.Contains(logs.String(), "synthetic-private") || strings.Contains(logs.String(), backend.URL) {
		t.Fatal("log retained a signed URL", logs.String())
	}
}

// A report still being read when the service closes must not change the
// totals its final summary already logged.
func TestFallbackReportAfterCloseIsRefused(t *testing.T) {
	backend := httptest.NewTLSServer(http.NotFoundHandler())
	defer backend.Close()
	s, b, _ := testService(t, backend)
	s.Close()
	request := httptest.NewRequest(http.MethodPost, "/fallback", strings.NewReader(`{"kind":"lease","reason":"timeout"}`))
	request.Header.Set("Authorization", "Bearer "+b.Token)
	recorder := httptest.NewRecorder()
	s.guestFallback(recorder, request)
	if recorder.Code != http.StatusUnauthorized || s.Snapshot() != (Summary{}) {
		t.Fatal("report counted after close", recorder.Code, s.Snapshot())
	}
}
