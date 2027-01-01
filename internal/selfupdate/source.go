package selfupdate

import (
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// Source fetches and verifies signed bivouac releases from GitHub Releases.
type Source struct {
	Repo      string
	PublicKey *mldsa.PublicKey
	Transport http.RoundTripper
}

type githubRelease struct {
	Tag        string        `json:"tag_name"`
	Draft      bool          `json:"draft"`
	Prerelease bool          `json:"prerelease"`
	Assets     []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Digest string `json:"digest"`
	Size   int64  `json:"size"`
	URL    string `json:"browser_download_url"`
}

// ValidRepo checks owner/name format with no path traversal or URL metacharacters.
func ValidRepo(repo string) bool {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return false
	}
	validPart := func(s string) bool {
		return len(s) <= 100 && s != "." && s != ".." && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") == ""
	}
	return validPart(owner) && validPart(name)
}

func (s Source) repo() (string, error) {
	r := s.Repo
	if r == "" {
		r = DefaultRepo
	}
	if !ValidRepo(r) {
		return "", errors.New("invalid release repository")
	}
	return r, nil
}

// Resolve fetches and cryptographically verifies release.json + release.json.sig
// for the latest stable release (when version == "") or an exact version tag.
func (s Source) Resolve(ctx context.Context, version string) (Manifest, error) {
	if s.PublicKey == nil || s.PublicKey.Parameters() != mldsa.MLDSA87() {
		return Manifest{}, errors.New("release signing public key is not configured")
	}
	repo, err := s.repo()
	if err != nil {
		return Manifest{}, err
	}
	endpoint := "https://api.github.com/repos/" + repo + "/releases/latest"
	if version != "" {
		if !ValidVersion(version) {
			return Manifest{}, fmt.Errorf("invalid release version %q", version)
		}
		endpoint = "https://api.github.com/repos/" + repo + "/releases/tags/" + Tag(version)
	}
	body, err := s.getBytes(ctx, endpoint, true, MaxManifestBytes)
	if err != nil {
		return Manifest{}, err
	}
	var rel githubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return Manifest{}, errors.New("invalid GitHub release metadata")
	}
	if rel.Draft || rel.Prerelease || !ValidVersion(rel.Tag) {
		return Manifest{}, errors.New("expected a stable bivouac release")
	}
	if version != "" && Tag(rel.Tag) != Tag(version) {
		return Manifest{}, fmt.Errorf("release tag %q does not match requested %q", rel.Tag, version)
	}

	manifestURL, err := releaseAssetURL(repo, rel, "release.json")
	if err != nil {
		return Manifest{}, err
	}
	sigURL, err := releaseAssetURL(repo, rel, "release.json.sig")
	if err != nil {
		return Manifest{}, err
	}

	rawManifest, err := s.getBytes(ctx, manifestURL, false, MaxManifestBytes)
	if err != nil {
		return Manifest{}, fmt.Errorf("download release.json: %w", err)
	}
	rawSig, err := s.getBytes(ctx, sigURL, false, MaxSignatureBytes)
	if err != nil {
		return Manifest{}, fmt.Errorf("download release.json.sig: %w", err)
	}
	if err := VerifySignature(s.PublicKey, rawManifest, string(rawSig)); err != nil {
		return Manifest{}, err
	}
	m, err := DecodeManifest(rawManifest)
	if err != nil {
		return Manifest{}, err
	}
	if Tag(m.Version) != Tag(rel.Tag) {
		return Manifest{}, fmt.Errorf("signed manifest version %q does not match release tag %q", m.Version, rel.Tag)
	}

	// Cross-check every signed asset against the GitHub release asset metadata.
	prefix := "https://github.com/" + repo + "/releases/download/" + Tag(rel.Tag) + "/"
	for platform, a := range m.Assets {
		if a.URL != prefix+a.Name {
			return Manifest{}, fmt.Errorf("asset URL for %s does not match repository release %s", platform, rel.Tag)
		}
		ga, ok := findAsset(rel, a.Name)
		if !ok || ga.State != "uploaded" || ga.Size != a.Size || ga.URL != a.URL {
			return Manifest{}, fmt.Errorf("release asset %q metadata does not match signed manifest", a.Name)
		}
		if ga.Digest != "" {
			if digest, ok := strings.CutPrefix(ga.Digest, "sha256:"); !ok || digest != a.SHA256 {
				return Manifest{}, fmt.Errorf("release asset %q digest does not match signed manifest", a.Name)
			}
		}
	}
	return m, nil
}

// Download fetches a verified asset archive into w, enforcing exact size and SHA-256.
func (s Source) Download(ctx context.Context, asset Asset, w io.Writer) error {
	if !validSHA256(asset.SHA256) || asset.Size <= 0 || asset.Size > MaxArchiveBytes || !strings.HasPrefix(asset.URL, "https://github.com/") {
		return errors.New("invalid release asset metadata")
	}
	resp, err := s.get(ctx, asset.URL, false)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.ContentLength >= 0 && resp.ContentLength != asset.Size {
		return errors.New("unexpected release archive size")
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(resp.Body, asset.Size+1))
	if err != nil || n != asset.Size || hex.EncodeToString(h.Sum(nil)) != asset.SHA256 {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return errors.New("release archive failed size or SHA-256 verification")
	}
	return nil
}

func findAsset(rel githubRelease, name string) (githubAsset, bool) {
	var found githubAsset
	count := 0
	for _, a := range rel.Assets {
		if a.Name == name {
			found = a
			count++
		}
	}
	return found, count == 1
}

func releaseAssetURL(repo string, rel githubRelease, name string) (string, error) {
	expected := "https://github.com/" + repo + "/releases/download/" + Tag(rel.Tag) + "/" + name
	a, ok := findAsset(rel, name)
	if !ok || a.State != "uploaded" || a.URL != expected {
		return "", fmt.Errorf("release %s missing verified asset %q", rel.Tag, name)
	}
	return expected, nil
}

func (s Source) get(ctx context.Context, endpoint string, metadata bool) (*http.Response, error) {
	client := http.Client{
		Transport: s.Transport,
		Timeout:   10 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if metadata || len(via) > 3 || req.URL.Scheme != "https" || req.URL.User != nil ||
				req.URL.Host != "release-assets.githubusercontent.com" {
				return http.ErrUseLastResponse
			}
			req.Header.Del("Referer")
			return nil
		},
	}
	if metadata {
		client.Timeout = 30 * time.Second
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, errors.New("invalid release request")
	}
	req.Header.Set("User-Agent", "bivouac")
	req.Header.Set("Accept-Encoding", "identity")
	if metadata {
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2026-03-10")
	}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("bivouac release request failed")
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("bivouac release request returned HTTP %d", resp.StatusCode)
	}
	return resp, nil
}

func (s Source) getBytes(ctx context.Context, endpoint string, metadata bool, limit int64) ([]byte, error) {
	resp, err := s.get(ctx, endpoint, metadata)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("release response exceeds limit or failed to read")
	}
	return b, nil
}
