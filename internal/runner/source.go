package runner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Source uses public release metadata and downloads. Only retirement checks
// use the installation's authenticated organization or repository client.
type Source struct {
	Retirement interface {
		RunnerSchedule(context.Context, string) (time.Time, time.Time, error)
	}
	transport http.RoundTripper
	latest    *latestRelease
}

type latestRelease struct {
	body   []byte
	err    error
	loaded bool
}

// Cycle shares one latest-release response across a sequential provider scan.
func (s Source) Cycle() Source {
	s.latest = &latestRelease{}
	return s
}

type throttled struct{ until time.Time }

func (e throttled) Error() string {
	return "GitHub runner release requests throttled until " + e.until.UTC().Format(time.RFC3339)
}

func RetryAfter(err error) time.Time {
	var limit throttled
	if errors.As(err, &limit) {
		return limit.until
	}
	return time.Time{}
}

func retryAt(h http.Header, now time.Time) time.Time {
	if n, err := strconv.ParseUint(h.Get("Retry-After"), 10, 32); err == nil && n > 0 {
		return now.Add(time.Duration(n) * time.Second)
	}
	if date, err := http.ParseTime(h.Get("Retry-After")); err == nil && date.After(now) {
		return date
	}
	if n, err := strconv.ParseInt(h.Get("X-RateLimit-Reset"), 10, 64); err == nil && n > now.Unix() {
		return time.Unix(n, 0)
	}
	return now.Add(6 * time.Hour)
}

func ValidTarget(t Target) bool {
	switch t {
	case "win-x64", "linux-x64", "linux-arm64", "osx-arm64":
		return true
	}
	return false
}

// ValidVersion accepts canonical stable versions usable as path components.
func ValidVersion(v string) bool {
	if len(v) < 5 || len(v) > 14 || strings.Count(v, ".") != 2 {
		return false
	}
	for part := range strings.SplitSeq(v, ".") {
		if len(part) == 0 || len(part) > 4 || (len(part) > 1 && part[0] == '0') || strings.Trim(part, "0123456789") != "" {
			return false
		}
	}
	return true
}

func filename(t Target, version string) string {
	suffix := ".tar.gz"
	if t == "win-x64" {
		suffix = ".zip"
	}
	return "actions-runner-" + string(t) + "-" + version + suffix
}

func assetURL(t Target, version string) string {
	return "https://github.com/actions/runner/releases/download/v" + version + "/" + filename(t, version)
}

func (s Source) get(ctx context.Context, endpoint string, metadata bool) (*http.Response, error) {
	client := http.Client{Transport: s.transport, Timeout: 10 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		// Never follow a repository rename or a redirect to an arbitrary origin.
		if metadata || len(via) > 3 || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Host != "release-assets.githubusercontent.com" {
			return http.ErrUseLastResponse
		}
		req.Header.Del("Referer")
		return nil
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errors.New("invalid Actions runner request")
	}
	req.Header.Set("User-Agent", "bivouac")
	req.Header.Set("Accept-Encoding", "identity")
	if metadata {
		client.Timeout = 30 * time.Second
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2026-03-10")
	}
	resp, err := client.Do(req)
	if err != nil {
		// Redirect errors can include a signed asset URL.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("GitHub runner release request failed")
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden {
			return nil, throttled{retryAt(resp.Header, time.Now())}
		}
		return nil, fmt.Errorf("GitHub runner release returned HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

func validAsset(size int64, digest string) bool {
	return size > 0 && size <= 512<<20 && len(digest) == sha256.Size*2 && strings.Trim(digest, "0123456789abcdef") == ""
}

func (s Source) metadata(ctx context.Context, version string) (body []byte, err error) {
	path := "latest"
	if version != "" {
		path = "tags/v" + version
	} else if c := s.latest; c != nil {
		if c.loaded {
			return c.body, c.err
		}
		defer func() { c.body, c.err, c.loaded = body, err, true }()
	}
	resp, err := s.get(ctx, "https://api.github.com/repos/actions/runner/releases/"+path, true)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	const limit = 2 << 20
	body, err = io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || len(body) > limit {
		return nil, errors.New("invalid Actions runner release response")
	}
	return body, nil
}

// Resolve selects the exact official asset. An empty version follows the
// stable release selected by actions/runner.
func (s Source) Resolve(ctx context.Context, t Target, version string) (Archive, error) {
	if !ValidTarget(t) || (version != "" && !ValidVersion(version)) {
		return Archive{}, errors.New("invalid runner target or version")
	}
	b, err := s.metadata(ctx, version)
	if err != nil {
		return Archive{}, err
	}
	var release struct {
		Tag               string `json:"tag_name"`
		Draft, Prerelease bool
		Assets            []struct {
			Name, State, Digest string
			Size                int64
			URL                 string `json:"browser_download_url"`
		}
	}
	if json.Unmarshal(b, &release) != nil {
		return Archive{}, errors.New("invalid Actions runner release response")
	}
	v, ok := strings.CutPrefix(release.Tag, "v")
	if !ok || !ValidVersion(v) || (version != "" && v != version) || release.Draft || release.Prerelease {
		return Archive{}, errors.New("expected a stable Actions runner release")
	}
	var result Archive
	for _, asset := range release.Assets {
		if asset.Name != filename(t, v) {
			continue
		}
		hash, ok := strings.CutPrefix(asset.Digest, "sha256:")
		if result.Version != "" || asset.State != "uploaded" || asset.URL != assetURL(t, v) || !ok || !validAsset(asset.Size, hash) {
			return Archive{}, errors.New("ambiguous or unverifiable Actions runner asset")
		}
		result = Archive{Version: v, SHA256: hash, Size: asset.Size}
	}
	if result.Version == "" {
		return Archive{}, fmt.Errorf("GitHub Actions runner %s has no %s archive", v, t)
	}
	return result, nil
}

// Download writes to private staging. The caller must discard it on error.
func (s Source) Download(ctx context.Context, t Target, a Archive, w io.Writer) error {
	if !ValidTarget(t) || !ValidVersion(a.Version) || !validAsset(a.Size, a.SHA256) {
		return errors.New("invalid Actions runner archive metadata")
	}
	resp, err := s.get(ctx, assetURL(t, a.Version), false)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.ContentLength >= 0 && resp.ContentLength != a.Size {
		return errors.New("unexpected Actions runner archive size")
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(resp.Body, a.Size+1))
	if err != nil || n != a.Size || hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("GitHub Actions runner download failed size or SHA-256 verification")
	}
	return nil
}

// Schedule returns registration and job assignment cutoff times. A zero
// date is authoritative only when GitHub successfully returned null.
func (s Source) Schedule(ctx context.Context, version string) (time.Time, time.Time, error) {
	if !ValidVersion(version) || s.Retirement == nil {
		return time.Time{}, time.Time{}, errors.New("GitHub Actions runner retirement schedule unavailable")
	}
	return s.Retirement.RunnerSchedule(ctx, version)
}
