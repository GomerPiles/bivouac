package setup

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type linuxTransport func(*http.Request) (*http.Response, error)

func (f linuxTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

const linuxSource = "https://example.invalid/linux.zip"

func linuxResponse(body string, size int64) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, ContentLength: size, Body: io.NopCloser(strings.NewReader(body))}
}

func TestFetchLinuxRejectsInvalidInputBeforeDownload(t *testing.T) {
	parent := t.TempDir()
	pin := strings.Repeat("a", 64)
	noRequest := linuxTransport(func(*http.Request) (*http.Response, error) {
		t.Fatal("unexpected network request")
		return nil, nil
	})
	for _, source := range []string{"http://example.invalid", "https:///file", "https://user@example.invalid/file", linuxSource + "?page=1", linuxSource + "?", linuxSource + "#part", linuxSource + "#"} {
		if _, err := fetchLinux(t.Context(), source, pin, parent, noRequest); err == nil || strings.Contains(err.Error(), "example.invalid") {
			t.Error("invalid source accepted or echoed")
		}
	}
	for _, bad := range []string{"", pin + "a", "X" + pin[1:]} {
		if _, err := fetchLinux(t.Context(), linuxSource, bad, parent, noRequest); err == nil {
			t.Error("invalid SHA-256 accepted")
		}
	}
}

func TestFetchLinuxVerifiesBeforePublicationAndReuse(t *testing.T) {
	dir := t.TempDir()
	pin := fmt.Sprintf("%x", sha256.Sum256([]byte("data")))
	calls := 0
	run := linuxTransport(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Header.Get("Referer") != "" || req.Header.Get("Authorization") != "" {
			t.Fatal("redirect forwarded sensitive headers")
		}
		if calls <= 2 {
			resp := linuxResponse("", 0)
			resp.StatusCode = http.StatusFound
			resp.Header = http.Header{"Location": {fmt.Sprintf("https://cdn.invalid/file?page=%d", calls)}}
			return resp, nil
		}
		if calls > 3 {
			t.Fatal("existing file should prevent download")
		}
		return linuxResponse("data", -1), nil
	})
	path, err := fetchLinux(t.Context(), linuxSource, strings.ToUpper(pin), dir, run)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := fetchLinux(t.Context(), linuxSource, pin, dir, run); err != nil || got != path || calls != 3 {
		t.Fatal("verified download was not reused")
	}
	if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := fetchLinux(t.Context(), linuxSource, pin, dir, run); err == nil || got != "" {
		t.Fatal("accepted changed ZIP")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "changed" {
		t.Fatal("replaced an existing ZIP")
	}
}

func TestFetchLinuxFailureLeavesNoFiles(t *testing.T) {
	dir := t.TempDir()
	pin := fmt.Sprintf("%x", sha256.Sum256([]byte("data")))
	for _, tc := range []string{"http://cdn.invalid", "https://user@cdn.invalid", "https://cdn.invalid/loop", "bad pin", "empty", "oversize", "truncated", "transport"} {
		calls := 0
		run := linuxTransport(func(req *http.Request) (*http.Response, error) {
			calls++
			if calls > 6 || (tc != "https://cdn.invalid/loop" && calls > 1) {
				t.Fatal("followed refused redirect")
			}
			switch tc {
			case "bad pin":
				return linuxResponse("oops", 4), nil
			case "empty":
				return linuxResponse("", 0), nil
			case "oversize":
				return linuxResponse("data", maxLinuxZip+1), nil
			case "truncated":
				return linuxResponse("data", 5), nil
			case "transport":
				return nil, errors.New("private diagnostic")
			}
			resp := linuxResponse("", 0)
			resp.StatusCode = http.StatusFound
			resp.Header = http.Header{"Location": {tc}}
			return resp, nil
		})
		path, err := fetchLinux(t.Context(), linuxSource, pin, dir, run)
		if err == nil || path != "" || strings.Contains(err.Error(), ".invalid") || strings.Contains(err.Error(), "private") {
			t.Errorf("%s accepted or error leaked source", tc)
		}
		if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
			t.Fatal("left unverified files")
		}
	}
}

func TestFetchLinuxCancellationAndPublicationRace(t *testing.T) {
	dir := t.TempDir()
	pin := fmt.Sprintf("%x", sha256.Sum256([]byte("data")))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := FetchLinux(ctx, linuxSource, pin, dir); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
	existing := filepath.Join(dir, "linux-"+pin+".zip")
	run := linuxTransport(func(*http.Request) (*http.Response, error) {
		if err := os.WriteFile(existing, []byte("other"), 0600); err != nil {
			t.Fatal(err)
		}
		return linuxResponse("data", 4), nil
	})
	if _, err := fetchLinux(t.Context(), linuxSource, pin, dir, run); err == nil {
		t.Fatal("publication replaced a concurrent file")
	}
	if data, err := os.ReadFile(existing); err != nil || string(data) != "other" {
		t.Fatal("modified a concurrent file")
	}
}
