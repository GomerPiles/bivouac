package cache

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// registryBackend serves one blob the way ghcr.io does: an authorized HEAD
// answers 200 with its length and digest, and a GET redirects to storage.
type registryBackend struct {
	t                 *testing.T
	content           atomic.Value // string served by storage
	digest            string
	headRedirects     atomic.Bool // HEAD answers with a storage redirect.
	headDigest        atomic.Bool // HEAD omits Docker-Content-Digest when false.
	heads, gets, sent atomic.Int32
}

func newRegistryBackend(t *testing.T, content string) *registryBackend {
	sum := sha256.Sum256([]byte(content))
	b := &registryBackend{t: t, digest: hex.EncodeToString(sum[:])}
	b.content.Store(content)
	b.headDigest.Store(true)
	return b
}

func (b *registryBackend) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Proxy-Authorization") != "" {
		b.t.Error("guest capability reached a registry")
	}
	content := b.content.Load().(string)
	if r.Host == "pkg-containers.githubusercontent.com" {
		if r.Header.Get("Authorization") != "" || r.Header.Get("Referer") != "" {
			b.t.Error("registry credential or referer followed the redirect to storage")
		}
		b.sent.Add(1)
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		_, _ = io.WriteString(w, content)
		return
	}
	if !strings.HasSuffix(r.URL.Path, "/blobs/sha256:"+b.digest) {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("Authorization") != "Bearer pull" || strings.Contains(r.URL.Path, "/private/") {
		w.Header().Set("WWW-Authenticate", `Bearer realm="https://ghcr.io/token"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if r.Method == http.MethodHead {
		b.heads.Add(1)
		if b.headRedirects.Load() {
			w.Header().Set("Location", "https://pkg-containers.githubusercontent.com/blobs/sha256:"+b.digest+"?sig=signed")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		if b.headDigest.Load() {
			w.Header().Set("Docker-Content-Digest", "sha256:"+b.digest)
		}
		return
	}
	b.gets.Add(1)
	w.Header().Set("Location", "https://pkg-containers.githubusercontent.com/blobs/sha256:"+b.digest+"?sig=signed")
	w.WriteHeader(http.StatusTemporaryRedirect)
}

func pullBlob(t *testing.T, client *http.Client, host, repo, digest, token string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/v2/"+repo+"/blobs/sha256:"+digest, nil)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	data, _ := io.ReadAll(response.Body)
	return response.StatusCode, string(data)
}

func TestRegistryBlobsAreCachedByDigestAndAuthorizedUpstream(t *testing.T) {
	backend := newRegistryBackend(t, "layer bytes")
	service, client, bootstrap := proxyFixtureWith(t, backend, (*Service).EnableContainerImages)
	if !bootstrap.ContainerImages {
		t.Fatal("grant did not carry container images")
	}
	if code, data := pullBlob(t, client, "ghcr.io", "org/one", backend.digest, "pull"); code != 200 || data != "layer bytes" {
		t.Fatalf("cold pull %d %q", code, data)
	}
	// Another repository and another registry share the stored layer.
	for _, pull := range [][2]string{{"ghcr.io", "org/one"}, {"ghcr.io", "org/two"}, {"registry-1.docker.io", "library/base"}} {
		if code, data := pullBlob(t, client, pull[0], pull[1], backend.digest, "pull"); code != 200 || data != "layer bytes" {
			t.Fatalf("warm pull %v: %d %q", pull, code, data)
		}
	}
	if backend.gets.Load() != 1 || backend.sent.Load() != 1 || backend.heads.Load() != 4 {
		t.Fatalf("cold/warm counts: gets %d sent %d heads %d", backend.gets.Load(), backend.sent.Load(), backend.heads.Load())
	}
	// Without credentials that reach the blob upstream, no stored byte is served.
	for _, pull := range [][2]string{{"org/one", ""}, {"org/private", "pull"}} {
		if code, data := pullBlob(t, client, "ghcr.io", pull[0], backend.digest, pull[1]); code != http.StatusUnauthorized || data == "layer bytes" {
			t.Fatalf("unauthorized pull %v served %d %q", pull, code, data)
		}
	}
	waitSummary(t, service, Summary{Images: Counters{Hits: 3, HitBytes: 33, Misses: 1, MissBytes: 11, Bypasses: 2, Failures: 2}})
	if count, _, _ := service.store.Stats(); count != 1 {
		t.Fatalf("layer stored %d times", count)
	}
	// Only the registry's own 200 naming the digest authorizes a stored read:
	// a redirect or an unnamed digest sends the request upstream.
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, set := range []func(){func() { backend.headRedirects.Store(true) }, func() { backend.headRedirects.Store(false); backend.headDigest.Store(false) }} {
		set()
		gets := backend.gets.Load()
		if code, data := pullBlob(t, &direct, "ghcr.io", "org/one", backend.digest, "pull"); code != http.StatusTemporaryRedirect || data == "layer bytes" || backend.gets.Load() != gets+1 {
			t.Fatalf("unattested read was served locally: %d %q", code, data)
		}
	}
}

func TestRegistryBlobWithWrongContentIsNeverStored(t *testing.T) {
	backend := newRegistryBackend(t, "layer bytes")
	backend.content.Store("other bytes") // Same length, other digest.
	service, client, _ := proxyFixtureWith(t, backend, (*Service).EnableContainerImages)
	for range 2 {
		// The guest that started the fill receives the stream; its engine's own
		// digest check rejects it, as for a direct pull.
		_, _ = pullBlob(t, client, "ghcr.io", "org/one", backend.digest, "pull")
	}
	if backend.sent.Load() != 2 {
		t.Fatalf("mismatched content was served from the store: %d upstream reads", backend.sent.Load())
	}
	if count, _, _ := service.store.Stats(); count != 0 {
		t.Fatal("content that does not match its digest was stored")
	}
}

func TestRegistryHostsStayOpaqueWithoutContainerImages(t *testing.T) {
	backend := newRegistryBackend(t, "layer bytes")
	service, client, bootstrap := proxyFixture(t, backend)
	if bootstrap.ContainerImages {
		t.Fatal("container images granted without the service setting")
	}
	// A guest whose engine bivouac does not configure gets no images either.
	service.EnableContainerImages()
	var other Bootstrap
	if data, err := service.Issue("other", GrantCapabilities{ReleaseProxy: true}); err != nil || json.Unmarshal(data, &other) != nil || other.ContainerImages || !other.ReleaseProxy {
		t.Fatal("container images granted without the guest capability")
	}
	req, _ := http.NewRequest(http.MethodGet, "https://ghcr.io/v2/org/one/blobs/sha256:"+backend.digest, nil)
	req.Header.Set("Authorization", "Bearer pull")
	// An opaque tunnel reaches the fixture's own certificate, which does not
	// name ghcr.io: only interception would present a ghcr.io leaf.
	if response, err := client.Do(req); err == nil {
		_ = response.Body.Close()
		t.Fatal("registry traffic was decrypted without container images")
	}
	if backend.heads.Load() != 0 || backend.gets.Load() != 0 {
		t.Fatal("registry request reached the cache path")
	}
}

func TestRegistryBlobRequestPolicy(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	for _, c := range []struct {
		method, raw string
		header      string
		want        bool
	}{
		{"GET", "https://ghcr.io/v2/org/image/blobs/sha256:" + digest, "", true},
		{"GET", "https://registry-1.docker.io/v2/library/base/blobs/sha256:" + digest, "", true},
		{"GET", "https://ghcr.io/v2/org/blobs/sha256:x/blobs/sha256:" + digest, "", true},
		{"HEAD", "https://ghcr.io/v2/org/image/blobs/sha256:" + digest, "", false},
		{"GET", "https://ghcr.io/v2/org/image/manifests/sha256:" + digest, "", false},
		{"GET", "https://ghcr.io/v2/org/image/blobs/sha512:" + digest + digest, "", false},
		{"GET", "https://ghcr.io/v2/org/image/blobs/sha256:" + strings.ToUpper(digest), "", false},
		{"GET", "https://ghcr.io/v2/org/image/blobs/sha256:" + digest + "?x=1", "", false},
		{"GET", "https://ghcr.io/v2/blobs/sha256:" + digest, "", false},
		{"GET", "https://ghcr.io/v2/org/image/blobs/sha256:" + digest, "Range", false},
		{"GET", "https://quay.io/v2/org/image/blobs/sha256:" + digest, "", false},
		{"GET", "http://ghcr.io/v2/org/image/blobs/sha256:" + digest, "", false},
	} {
		u, _ := url.Parse(c.raw)
		r := &http.Request{Method: c.method, URL: u, Header: http.Header{}}
		if c.header != "" {
			r.Header.Set(c.header, "bytes=0-")
		}
		if got, ok := blobDigest(r); ok != c.want || ok && got != digest {
			t.Errorf("%s %s: got %q %v", c.method, c.raw, got, ok)
		}
	}
	for raw, want := range map[string]bool{
		"https://pkg-containers.githubusercontent.com/blobs/x":          true,
		"https://production.cloudfront.docker.com/registry-v2/x":        true,
		"https://docker-images-prod.example.r2.cloudflarestorage.com/x": false,
		"https://ghcr.io/v2/x":                                                  false,
		"http://pkg-containers.githubusercontent.com/blobs/x":                   false,
		"https://pkg-containers.githubusercontent.com:8443/blobs/x":             false,
		"https://example.com/x":                                                 false,
		"https://objects.githubusercontent.com/github-production-release-asset": false,
	} {
		u, _ := url.Parse(raw)
		if got := registryRedirect(&http.Request{URL: u}, nil) == nil; got != want {
			t.Errorf("redirect %s: %v", raw, got)
		}
	}
}

func TestGuestContainerEngineSettings(t *testing.T) {
	unit, err := engineProxyUnit("http://127.0.0.1:41234", "127.0.0.1,localhost,192.0.2.1")
	if err != nil || string(unit) != "[Service]\nEnvironment=\"HTTPS_PROXY=http://127.0.0.1:41234\" \"NO_PROXY=127.0.0.1,localhost,192.0.2.1\"\n" {
		t.Fatalf("unexpected unit %q %v", unit, err)
	}
	for _, bad := range [][2]string{
		{"http://10.0.0.1:3128", "localhost"},
		{"https://127.0.0.1:3128", "localhost"},
		{"http://127.0.0.1:0", "localhost"},
		{"http://127.0.0.1:03128", "localhost"},
		{"http://127.0.0.1:3128/path", "localhost"},
		{"http://127.0.0.1:3128", "localhost\"\nExecStartPre=/bin/true"},
		{"http://127.0.0.1:3128", ""},
	} {
		if _, err := engineProxyUnit(bad[0], bad[1]); err == nil {
			t.Errorf("accepted %q %q", bad[0], bad[1])
		}
	}
	dir := t.TempDir()
	if configured, err := GuestContainerEngine(context.Background(), dir, nil); configured || err != nil {
		t.Fatal("engine configured without cache setup", err)
	}
	data, _ := json.Marshal(Bootstrap{URL: "https://127.0.0.1:1", ReleaseProxy: true})
	if err := os.WriteFile(filepath.Join(dir, guestConfigFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if configured, err := GuestContainerEngine(context.Background(), dir, []string{"HTTPS_PROXY=http://127.0.0.1:1", "NO_PROXY=localhost"}); configured || err != nil {
		t.Fatal("engine configured without container images", err)
	}
	data, _ = json.Marshal(Bootstrap{URL: "https://127.0.0.1:1", ReleaseProxy: true, ContainerImages: true})
	if err := os.WriteFile(filepath.Join(dir, guestConfigFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := GuestContainerEngine(context.Background(), dir, nil); err == nil {
		t.Fatal("engine setup accepted a missing bridge")
	}
}
