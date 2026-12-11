package cache

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Every lease the guest abandons or is refused leaves a controller log line;
// refusals the guest waited for and reported fallbacks count as bypasses once.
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

	// A refusal the guest receives is counted by the host.
	if status, err := post(context.Background(), "/lease", map[string]string{"url": backend.URL + "/refused?sig=synthetic-private"}); err != nil || status != http.StatusBadGateway {
		t.Fatal("refused lease", status, err)
	}
	waitLog(`"msg":"cache lease unavailable","reason":"upstream_status","status":403`)
	waitSummary(t, s, Summary{Archives: Counters{Bypasses: 1}})

	// A guest that stops waiting is logged by the host but counted only by
	// the guest's own report, which the host cannot see otherwise.
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-entered; cancel() }()
	if _, err := post(ctx, "/lease", map[string]string{"url": backend.URL + "/stalled?sig=synthetic-private"}); err == nil {
		t.Fatal("stalled lease answered")
	}
	waitLog(`"msg":"cache lease abandoned by guest","guest":"guest","stage":"upstream"`)
	waitSummary(t, s, Summary{Archives: Counters{Bypasses: 1}})
	if status, err := post(context.Background(), "/fallback", map[string]string{"kind": "lease", "reason": "timeout"}); err != nil || status != http.StatusNoContent {
		t.Fatal("fallback report", status, err)
	}
	waitLog(`"msg":"cache lease bypassed by guest","guest":"guest","reason":"timeout"`)
	waitSummary(t, s, Summary{Archives: Counters{Bypasses: 2}})
	if status, err := post(context.Background(), "/fallback", map[string]string{"kind": "upload", "reason": "transport"}); err != nil || status != http.StatusNoContent {
		t.Fatal("upload fallback report", status, err)
	}
	waitLog(`"msg":"cache upload claim bypassed by guest","guest":"guest","reason":"transport"`)
	waitSummary(t, s, Summary{Archives: Counters{Bypasses: 2}})

	// Requests the host cannot lease are refusals the guest receives.
	if status, err := post(context.Background(), "/lease", map[string]string{"url": "https://elsewhere.example/archive?sig=synthetic-private"}); err != nil || status != http.StatusBadRequest {
		t.Fatal("unsupported lease", status, err)
	}
	waitLog(`"msg":"cache lease unavailable","reason":"unsupported_upstream"`)
	waitSummary(t, s, Summary{Archives: Counters{Bypasses: 3}})

	// A refusal reached after the guest left is the guest's to report.
	s.mu.Lock()
	for i := range 64 {
		s.leases["held"+strconv.Itoa(i)] = lease{token: b.Token, expires: time.Now().Add(time.Minute)}
	}
	s.mu.Unlock()
	gone, leave := context.WithCancel(context.Background())
	leave()
	request := httptest.NewRequestWithContext(gone, http.MethodPost, "/lease", strings.NewReader(`{"url":"`+backend.URL+`/archive?sig=synthetic-private"}`))
	request.Header.Set("Authorization", "Bearer "+b.Token)
	s.createLease(httptest.NewRecorder(), request)
	waitLog(`"reason":"lease_limit","status":0,"bytes":0,"elapsed_ms"`)
	waitLog(`"guest_waiting":false`)
	waitSummary(t, s, Summary{Archives: Counters{Bypasses: 3}})
	s.mu.Lock()
	for i := range 64 {
		delete(s.leases, "held"+strconv.Itoa(i))
	}
	s.mu.Unlock()

	// Reports carry only fixed values from an authorized guest, in origin
	// form, and are bounded.
	for _, reason := range []string{"response", "unmapped"} {
		if status, _ := post(context.Background(), "/fallback", map[string]string{"kind": "lease", "reason": reason}); status != http.StatusNoContent {
			t.Fatal("fixed reason refused", reason, status)
		}
	}
	waitSummary(t, s, Summary{Archives: Counters{Bypasses: 5}})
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
	} {
		if status, err := post(context.Background(), "/fallback", body); err != nil || status != http.StatusBadRequest {
			t.Fatal("free-form report accepted", body, status, err)
		}
	}
	for range maxFallbackReports - 4 {
		if status, _ := post(context.Background(), "/fallback", map[string]string{"kind": "lease", "reason": "timeout"}); status != http.StatusNoContent {
			t.Fatal("report within bound refused", status)
		}
	}
	if status, _ := post(context.Background(), "/fallback", map[string]string{"kind": "lease", "reason": "timeout"}); status != http.StatusTooManyRequests {
		t.Fatal("report bound not enforced", status)
	}
	waitSummary(t, s, Summary{Archives: Counters{Bypasses: maxFallbackReports + 1}})
	// A lease that expires before its read sends the preload to GitHub.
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
	waitSummary(t, s, Summary{Archives: Counters{Bypasses: maxFallbackReports + 2}})
	s.Revoke("guest")
	if status, _ := post(context.Background(), "/fallback", map[string]string{"kind": "lease", "reason": "timeout"}); status != http.StatusUnauthorized {
		t.Fatal("revoked guest reported", status)
	}
	if strings.Contains(logs.String(), "synthetic-private") || strings.Contains(logs.String(), backend.URL) {
		t.Fatal("log retained a signed URL", logs.String())
	}
}
