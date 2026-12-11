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

// Every lease the guest abandons or is refused leaves a controller log line;
// refusals the guest waited for and reported fallbacks count as bypasses once.
func TestLeaseFallbacksAreLoggedAndCountedOnce(t *testing.T) {
	release := make(chan struct{})
	backend := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/stalled":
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
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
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

	// Reports carry only fixed values from an authorized guest, and are bounded.
	for _, body := range []any{
		map[string]string{"kind": "lease", "reason": "anything else"},
		map[string]string{"kind": "object", "reason": "timeout"},
		map[string]string{"kind": "lease", "reason": "timeout", "detail": "x"},
	} {
		if status, err := post(context.Background(), "/fallback", body); err != nil || status != http.StatusBadRequest {
			t.Fatal("free-form report accepted", body, status, err)
		}
	}
	for range maxFallbackReports - 2 {
		if status, _ := post(context.Background(), "/fallback", map[string]string{"kind": "lease", "reason": "timeout"}); status != http.StatusNoContent {
			t.Fatal("report within bound refused", status)
		}
	}
	if status, _ := post(context.Background(), "/fallback", map[string]string{"kind": "lease", "reason": "timeout"}); status != http.StatusTooManyRequests {
		t.Fatal("report bound not enforced", status)
	}
	waitSummary(t, s, Summary{Archives: Counters{Bypasses: maxFallbackReports}})
	s.Revoke("guest")
	if status, _ := post(context.Background(), "/fallback", map[string]string{"kind": "lease", "reason": "timeout"}); status != http.StatusUnauthorized {
		t.Fatal("revoked guest reported", status)
	}
	if strings.Contains(logs.String(), "synthetic-private") || strings.Contains(logs.String(), backend.URL) {
		t.Fatal("log retained a signed URL", logs.String())
	}
}
