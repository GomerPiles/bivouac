package runner

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type releases struct {
	version                          string
	downloads                        int
	broken, offline, missingSchedule bool
	cutoff                           map[string]time.Time
}

func (r *releases) RunnerSchedule(_ context.Context, version string) (time.Time, time.Time, error) {
	if r.missingSchedule {
		return time.Time{}, time.Time{}, errors.New("offline")
	}
	return r.cutoff[version], time.Time{}, nil
}

func (r *releases) source() Source {
	return Source{Retirement: r, transport: releaseTransport(func(req *http.Request) (*http.Response, error) {
		if r.offline {
			return nil, errors.New("offline")
		}
		if req.URL.Host == "api.github.com" {
			v := r.version
			if _, tag, ok := strings.Cut(req.URL.Path, "/tags/v"); ok {
				v = tag
			}
			return releaseResponse(fmt.Sprintf(`{"tag_name":"v%s","assets":[{"name":"%s","browser_download_url":"%s","state":"uploaded","size":%d,"digest":"sha256:%x"}]}`, v, filename("win-x64", v), assetURL("win-x64", v), len(v), sha256.Sum256([]byte(v)))), nil
		}
		r.downloads++
		if r.broken {
			return releaseResponse("corrupt"), nil
		}
		_, v, _ := strings.Cut(req.URL.Path, "/download/v")
		v, _, _ = strings.Cut(v, "/")
		return releaseResponse(v), nil
	})}
}

func TestRunnerPromotionAndOfflineRollback(t *testing.T) {
	s := &Store{Dir: t.TempDir(), Target: "win-x64"}
	r := &releases{version: "2.1.0"}
	refresh := func(pin string) Archive {
		t.Helper()
		if err := s.Refresh(t.Context(), r.source(), pin); err != nil {
			t.Fatal(err)
		}
		a, err := s.Candidate()
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	check := func(want string) {
		t.Helper()
		a, err := s.Active()
		if err != nil || a.Version != want || (want != "" && !verified(a)) {
			t.Fatalf("active = %v %v, want %s", a, err, want)
		}
	}
	a := refresh("")
	check("")
	if a.Version != "2.1.0" || !verified(a) {
		t.Fatal("missing staged candidate")
	}
	if err := s.Validated(a, nil); err != nil {
		t.Fatal(err)
	}
	check("2.1.0")
	if refresh("").Version != "" || r.downloads != 1 {
		t.Fatal("redundant download or validation")
	}
	r.version = "2.2.0"
	b := refresh("")
	if err := s.Validated(b, Invalid(errors.New("wrong version"))); err != nil {
		t.Fatal(err)
	}
	if refresh("").Version != "" {
		t.Fatal("bad candidate retried without backoff")
	}
	check("2.1.0")
	c := refresh("2.3.0")
	if err := s.Validated(b, nil); err == nil {
		t.Fatal("superseded candidate promoted")
	}
	if err := s.Validated(c, nil); err != nil {
		t.Fatal(err)
	}
	check("2.3.0")
	if refresh("").Version != "" {
		t.Fatal("lost pin")
	}
	r.offline = true
	if err := s.Rollback(); err != nil {
		t.Fatal(err)
	}
	check("2.1.0")
	if err := s.Refresh(t.Context(), r.source(), "auto"); err == nil {
		t.Fatal("offline success")
	}
	check("2.1.0")
	if err := s.Collect(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(b.Path); !os.IsNotExist(err) || !verified(c) || !verified(a) {
		t.Fatal("unexpected garbage collection")
	}
	r.offline = false
	if pending := refresh("auto"); pending.Version != "2.2.0" {
		t.Fatal("unpin", pending)
	}
}

func TestRunnerRetirementAndFailedDownload(t *testing.T) {
	s := &Store{Dir: t.TempDir(), Target: "win-x64"}
	r := &releases{version: "2.1.0", cutoff: map[string]time.Time{}}
	if err := s.Refresh(t.Context(), r.source(), ""); err != nil {
		t.Fatal(err)
	}
	a, _ := s.Candidate()
	if err := s.Validated(a, nil); err != nil {
		t.Fatal(err)
	}
	r.version = "2.2.0"
	r.broken = true
	r.cutoff[a.Version] = time.Now().Add(-time.Minute)
	if err := s.Refresh(t.Context(), r.source(), ""); err == nil {
		t.Fatal("accepted corrupt archive")
	}
	if _, err := s.Active(); err == nil {
		t.Fatal("failed to block expired runner")
	}
	r.broken = false
	r.missingSchedule = true
	if err := s.Refresh(t.Context(), r.source(), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Active(); err == nil {
		t.Fatal("forgot retirement during outage")
	}
	b, err := s.Candidate()
	if err != nil || b.Version != "2.2.0" {
		t.Fatal(b, err)
	}
	if err := s.Validated(b, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Rollback(); err == nil {
		t.Fatal("rollback to retired runner")
	}
	if a, err := s.Active(); err != nil || a.Version != "2.2.0" {
		t.Fatal(a, err)
	}
	if err := os.WriteFile(b.Path, []byte("wrong"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Refresh(t.Context(), r.source(), ""); err != nil || !verified(b) {
		t.Fatal("cache repair", err)
	}
}

func TestFailedPinPreservesSelectionAndHealth(t *testing.T) {
	s := &Store{Dir: t.TempDir(), Target: "win-x64"}
	r := &releases{version: "2.1.0", cutoff: map[string]time.Time{"2.0.0": time.Now().Add(-time.Hour)}}
	if err := s.Refresh(t.Context(), r.source(), ""); err != nil {
		t.Fatal(err)
	}
	before, err := s.read()
	if err != nil || !before.Pending.ScheduleKnown {
		t.Fatal("null dates are a checked schedule", err)
	}
	for _, kind := range []string{"retired", "missing", "unavailable", "download"} {
		target := "2.0.1"
		if kind == "retired" {
			target = "2.0.0"
		}
		r.missingSchedule, r.broken = kind == "unavailable", kind == "download"
		source := r.source()
		if kind == "missing" {
			source.Retirement = nil
		}
		if err := s.Refresh(t.Context(), source, target); err == nil {
			t.Fatal("pin accepted", kind)
		}
		if after, err := s.read(); err != nil || before != after {
			t.Fatal("rejected pin changed store", kind, err)
		}
	}
}

func TestRunnerRepairAndHelperPause(t *testing.T) {
	s := &Store{Dir: t.TempDir(), Target: "win-x64"}
	r := &releases{version: "2.1.0"}
	refresh := func() Archive {
		t.Helper()
		if err := s.Refresh(t.Context(), r.source(), ""); err != nil {
			t.Fatal(err)
		}
		a, err := s.Candidate()
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := refresh()
	if err := os.Remove(a.Path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Candidate(); err == nil {
		t.Fatal("missing candidate allowed")
	}
	if err := s.Validated(a, Invalid(errors.New("damaged"))); err != nil {
		t.Fatal(err)
	}
	if refresh() != a {
		t.Fatal("repair did not retry")
	}
	if err := s.Validated(a, fmt.Errorf("readiness: %w", IncompatibleHelper{})); err != nil {
		t.Fatal(err)
	}
	if refresh().Version != "" {
		t.Fatal("retry loop on old helper")
	}
	if status, warn, err := s.Health(); err != nil || !warn || !strings.Contains(status, "helper") {
		t.Fatal(status, warn, err)
	}
	if err := s.RequestUpdate(); err != nil || !s.UpdateRequested() {
		t.Fatal(err)
	}
	if refresh() != a || s.UpdateRequested() {
		t.Fatal("manual retry lost")
	}
}

func TestCollectKeepsLiveArchiveAndRecentDownloads(t *testing.T) {
	s := &Store{Dir: t.TempDir(), Target: "win-x64"}
	digest := strings.Repeat("a", 64)
	live, old, recent := s.path(digest), filepath.Join(s.Dir, ".download-123"), filepath.Join(s.Dir, ".download-456")
	for _, file := range []string{live, old, recent} {
		if err := os.WriteFile(file, nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	past := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(old, past, past); err != nil {
		t.Fatal(err)
	}
	if err := s.Collect(digest); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !os.IsNotExist(err) {
		t.Fatal("stale download retained")
	}
	for _, file := range []string{live, recent} {
		if _, err := os.Stat(file); err != nil {
			t.Fatal(err)
		}
	}
}

func TestReuseSetupArchive(t *testing.T) {
	root := t.TempDir()
	s := &Store{Dir: filepath.Join(root, "versions"), Target: "win-x64"}
	version := "2.1.0"
	a := Archive{Path: filepath.Join(root, "bootstrap.zip"), Version: version, Size: int64(len(version)), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(version)))}
	if err := os.WriteFile(a.Path, []byte(version), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Seed(a); err != nil {
		t.Fatal(err)
	}
	r := &releases{version: version}
	if err := s.Refresh(t.Context(), r.source(), ""); err != nil || r.downloads != 0 {
		t.Fatal("unexpected download after setup", err)
	}
	if pending, err := s.Candidate(); err != nil || pending.Version != "" {
		t.Fatal("repeating setup validation", pending, err)
	}
	if err := s.Seed(a); err == nil {
		t.Fatal("replaced existing store")
	}
	for _, r.version = range []string{"2.2.0", "2.3.0"} {
		if err := s.Refresh(t.Context(), r.source(), ""); err != nil {
			t.Fatal(err)
		}
		b, err := s.Candidate()
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Validated(b, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Collect(); err != nil || !verified(a) {
		t.Fatal("lost configured bootstrap archive", err)
	}
}

func TestRunnerStoreRejectsUnsafeManifest(t *testing.T) {
	s := &Store{Dir: t.TempDir(), Target: "win-x64"}
	if err := os.WriteFile(filepath.Join(s.Dir, "versions.json"), []byte(`{"current":{"version":"2.1.0","sha256":"../other","size":42}}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Active(); err == nil {
		t.Fatal("untrusted archive path accepted")
	}
	if err := s.Collect(); err == nil {
		t.Fatal("collection without valid manifest")
	}
}
