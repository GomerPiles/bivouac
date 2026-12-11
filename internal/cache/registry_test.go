package cache

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
	service, client, bootstrap := proxyFixtureWith(t, backend, WithContainerImages())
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
	// A ping, a token and a manifest pass upstream uncounted.
	for _, path := range []string{"/v2/", "/token?scope=repository:org/one:pull", "/v2/org/one/manifests/latest", "/v2/org/blobs/manifests/latest", "/v2/org/blobs/manifests/sha256:" + backend.digest} {
		req, _ := http.NewRequest(http.MethodGet, "https://ghcr.io"+path, nil)
		if response, err := client.Do(req); err != nil {
			t.Fatal(err)
		} else {
			_ = response.Body.Close()
		}
	}
	// A ranged blob GET is not cacheable but still counts as a bypass.
	ranged, _ := http.NewRequest(http.MethodGet, "https://ghcr.io/v2/org/one/blobs/sha256:"+backend.digest, nil)
	ranged.Header.Set("Authorization", "Bearer pull")
	ranged.Header.Set("Range", "bytes=0-")
	direct := *client
	direct.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if response, err := direct.Do(ranged); err != nil {
		t.Fatal(err)
	} else {
		_ = response.Body.Close()
	}
	waitSummary(t, service, Summary{Images: Counters{Hits: 3, HitBytes: 33, Misses: 1, MissBytes: 11, Bypasses: 3, Failures: 2}})
	if count, _, _ := service.store.Stats(); count != 1 {
		t.Fatalf("layer stored %d times", count)
	}
	// Only the registry's own 200 naming the digest authorizes a stored read:
	// a redirect or an unnamed digest sends the request upstream.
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
	service, client, _ := proxyFixtureWith(t, backend, WithContainerImages())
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
	server := httptest.NewTLSServer(backend)
	t.Cleanup(server.Close)
	for _, c := range []struct {
		name         string
		options      []StartOption
		capabilities GrantCapabilities
		rootNames    bool
	}{
		// The guest root never vouches for registries the service does not cache.
		{"service setting off", nil, GrantCapabilities{ReleaseProxy: true, ContainerImages: true}, false},
		// A guest whose engine bivouac does not configure gets no images either.
		{"guest capability off", []StartOption{WithContainerImages()}, GrantCapabilities{ReleaseProxy: true}, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			service, _, _ := testService(t, server, c.options...)
			proxyUpstream(service, server)
			client, bootstrap := proxyClient(t, service, server, c.capabilities)
			if bootstrap.ContainerImages || !bootstrap.ReleaseProxy {
				t.Fatal("container images granted without both settings")
			}
			block, _ := pem.Decode([]byte(bootstrap.CA))
			root, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				t.Fatal(err)
			}
			if slices.Contains(root.PermittedDNSDomains, "ghcr.io") != c.rootNames || slices.Contains(root.PermittedDNSDomains, "registry-1.docker.io") != c.rootNames || !slices.Contains(root.PermittedDNSDomains, "github.com") {
				t.Fatalf("root name constraints = %v", root.PermittedDNSDomains)
			}
			req, _ := http.NewRequest(http.MethodGet, "https://ghcr.io/v2/org/one/blobs/sha256:"+backend.digest, nil)
			req.Header.Set("Authorization", "Bearer pull")
			// An opaque tunnel reaches the backend's own certificate, which
			// does not name ghcr.io: only interception would present a leaf.
			if response, err := client.Do(req); err == nil {
				_ = response.Body.Close()
				t.Fatal("registry traffic was decrypted without container images")
			}
			if backend.heads.Load() != 0 || backend.gets.Load() != 0 {
				t.Fatal("registry request reached the cache path")
			}
		})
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
	for _, c := range []struct {
		registry, raw string
		want          bool
	}{
		{"ghcr.io", "https://pkg-containers.githubusercontent.com/blobs/x", true},
		{"registry-1.docker.io", "https://production.cloudfront.docker.com/registry-v2/x", true},
		{"registry-1.docker.io", "https://production.cloudflare.docker.com/registry-v2/x", true},
		{"registry-1.docker.io", "https://docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com/x", true},
		// Each registry reaches only its own storage.
		{"ghcr.io", "https://docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com/x", false},
		{"registry-1.docker.io", "https://pkg-containers.githubusercontent.com/blobs/x", false},
		{"registry-1.docker.io", "https://docker-images-prod.example.r2.cloudflarestorage.com/x", false},
		{"ghcr.io", "https://ghcr.io/v2/x", false},
		{"ghcr.io", "http://pkg-containers.githubusercontent.com/blobs/x", false},
		{"ghcr.io", "https://pkg-containers.githubusercontent.com:8443/blobs/x", false},
		{"ghcr.io", "https://example.com/x", false},
		{"ghcr.io", "https://objects.githubusercontent.com/github-production-release-asset", false},
	} {
		u, _ := url.Parse(c.raw)
		origin, _ := url.Parse("https://" + c.registry + "/v2/org/image/blobs/sha256:" + digest)
		if got := registryRedirect(&http.Request{URL: u, Header: http.Header{"Referer": {origin.String()}}}, []*http.Request{{URL: origin}}) == nil; got != c.want {
			t.Errorf("redirect %s from %s: %v", c.raw, c.registry, got)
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

func TestRegistryStreamEndsWhenItsGrantExpires(t *testing.T) {
	content := strings.Repeat("x", 1<<16)
	sum := sha256.Sum256([]byte(content))
	digest := hex.EncodeToString(sum[:])
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(len(content)))
		if r.Method == http.MethodHead {
			w.Header().Set("Docker-Content-Digest", "sha256:"+digest)
			return
		}
		if r.Host != "pkg-containers.githubusercontent.com" {
			w.Header().Del("Content-Length")
			w.Header().Set("Location", "https://pkg-containers.githubusercontent.com/blob?sig=signed")
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		_, _ = io.WriteString(w, content[:1])
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
		_, _ = io.WriteString(w, content[1:])
	})
	server := httptest.NewTLSServer(backend)
	t.Cleanup(server.Close)
	service, _, _ := testService(t, server, WithContainerImages())
	proxyUpstream(service, server)
	service.ttl = 2 * time.Second
	client, _ := proxyClient(t, service, server, GrantCapabilities{ReleaseProxy: true, ContainerImages: true})
	req, _ := http.NewRequest(http.MethodGet, "https://ghcr.io/v2/org/one/blobs/sha256:"+digest, nil)
	req.Header.Set("Authorization", "Bearer pull")
	start := time.Now()
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = response.Body.Close() }()
	data, err := io.ReadAll(response.Body)
	if err == nil || len(data) == len(content) {
		t.Fatalf("stream outlived its grant: %d bytes, err %v", len(data), err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("stream ended %s after the request, not at grant expiry", elapsed)
	}
}

func TestGuestEngineProxyMustCoverBothRegistries(t *testing.T) {
	const endpoint = "http://127.0.0.1:41234"
	for info, want := range map[string]bool{
		endpoint + "\n127.0.0.1,localhost,192.0.2.1\n": true,
		endpoint + "\n": true,
		endpoint + "\nexample.com,ghcr.io.example\n": true,
		endpoint + "\nghcr.io:8443,.ghcr.io\n":       true, // Another port; subdomains only.
		endpoint + "\nghcr\u3002io\n":                false,
		"http://127.0.0.1:9\n127.0.0.1\n":            false,
		"\n\n":                                       false,
		endpoint + "\n127.0.0.1,ghcr.io\n":           false,
		endpoint + "\n.docker.io\n":                  false,
		endpoint + "\nDOCKER.IO:443\n":               false,
		endpoint + "\n*.io\n":                        false,
		endpoint + "\n*\n":                           false,
	} {
		if got := engineProxied(info, endpoint); got != want {
			t.Errorf("engineProxied(%q) = %v", info, got)
		}
	}
}
