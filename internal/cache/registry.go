package cache

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Container image layers and configs are content-addressed blobs. The release
// proxy caches registry blob GETs by digest alone, so images, repositories
// and registries share each layer. Manifests, tags, token endpoints and every
// other registry request pass upstream uncached.

// registryHosts are the registries whose blob GETs are cached. Docker Hub's
// registry-mirrors setting cannot reach ghcr.io, so both use the proxy.
func registryHosts() []string { return []string{"ghcr.io", "registry-1.docker.io"} }

func registryHost(host string) bool { return slices.Contains(registryHosts(), host) }

// storageOrigins lists the exact hosts each registry redirects blob GETs to.
// Docker Hub serves paid accounts from Cloudflare, personal and anonymous
// pulls from an R2 bucket, and others from CloudFront.
func storageOrigins(registry string) []string {
	switch registry {
	case "ghcr.io":
		return []string{"pkg-containers.githubusercontent.com"}
	case "registry-1.docker.io":
		return []string{"production.cloudfront.docker.com", "production.cloudflare.docker.com", "docker-images-prod.6aa30f8b08e16409b46e0173d6de2f56.r2.cloudflarestorage.com"}
	}
	return nil
}

// registryRedirect follows a blob GET only to its own registry's storage
// origins. Go drops the registry credential across hosts; no hop carries a
// Referer, so a signed storage URL never reaches the next host.
func registryRedirect(r *http.Request, via []*http.Request) error {
	if len(via) == 0 || len(via) >= 5 {
		return errors.New("redirect limit")
	}
	r.Header.Del("Referer")
	if r.URL.Scheme != "https" || r.URL.Port() != "" || r.URL.User != nil || !slices.Contains(storageOrigins(strings.ToLower(via[0].URL.Hostname())), strings.ToLower(r.URL.Hostname())) {
		return errors.New("unsupported redirect")
	}
	return nil
}

// noRedirect keeps an authorization HEAD on the registry itself: only the
// registry's own answer shows that this repository grants the digest.
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// blobGET reports whether r is a GET on the registry route
// /v2/<name>/blobs/<algorithm>:<digest>, cacheable or not. The image counters
// cover exactly these requests.
func blobGET(r *http.Request) bool {
	if r.Method != http.MethodGet || !registryHost(strings.ToLower(r.URL.Hostname())) {
		return false
	}
	path := r.URL.Path
	i := strings.LastIndex(path, "/blobs/")
	if !strings.HasPrefix(path, "/v2/") || i <= len("/v2") {
		return false
	}
	reference := path[i+len("/blobs/"):]
	algorithm, digest, ok := strings.Cut(reference, ":")
	return ok && algorithm != "" && digest != "" && !strings.Contains(reference, "/")
}

// blobDigest returns the lowercase hex SHA-256 named by a plain registry blob
// GET. Ranged, conditional and cookie-carrying requests are not candidates.
func blobDigest(r *http.Request) (string, bool) {
	if !blobGET(r) || r.URL.Scheme != "https" || r.URL.RawQuery != "" || r.Body != nil && r.ContentLength != 0 {
		return "", false
	}
	for _, header := range []string{"Cookie", "Range", "If-Match", "If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range", "Cache-Control"} {
		if r.Header.Get(header) != "" {
			return "", false
		}
	}
	const marker = "/blobs/sha256:"
	path := r.URL.Path
	i := strings.LastIndex(path, marker)
	if i <= len("/v2") {
		return "", false
	}
	digest := path[i+len(marker):]
	if !digestString(digest) || digest != strings.ToLower(digest) {
		return "", false
	}
	return digest, true
}

func (s *Service) imagesAuthorized(token string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.grants[token]
	return ok && g.releaseProxy && g.containerImages && s.proxy.enabled.Load() && s.images && time.Now().Before(g.expires)
}

// cacheBlob serves a registry blob GET from the store, filling it on a miss.
// It reports false when the request should be forwarded upstream unchanged.
func (s *Service) cacheBlob(w http.ResponseWriter, r *http.Request, token string) bool {
	digest, ok := blobDigest(r)
	if !ok || !s.imagesAuthorized(token) || !s.hold() {
		return false
	}
	defer s.held.Done()
	// Every read, hit or miss, first shows the registry itself that the
	// guest's own credentials reach this blob in this repository: a 200 naming
	// the digest, not a redirect. The credentials stay in memory for this
	// request and its fill; nothing stores them.
	head := r.Clone(r.Context())
	head.Method = http.MethodHead
	head.Body = nil
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	client := &http.Client{Transport: s.client.Transport, CheckRedirect: noRedirect}
	response, err := client.Do(head.WithContext(ctx)) // #nosec G704 -- Registry host/path admission above; the public transport refuses host networks.
	if err != nil {
		reason, _ := failureDetails(upstreamFailure(err))
		s.log.Info("registry cache bypass", "reason", reason)
		return false
	}
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || response.ContentLength < 0 || response.ContentLength > s.store.maxObject || response.Header.Get("Content-Encoding") != "" ||
		response.Header.Get("Docker-Content-Digest") != "sha256:"+digest {
		s.log.Info("registry cache bypass", "reason", "upstream_identity_or_policy", "status", response.StatusCode)
		return false
	}
	size := response.ContentLength
	key := "oci:sha256:" + digest
	label := s.store.label(key)
	headers := func() {
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.Header().Set("Docker-Content-Digest", "sha256:"+digest)
		w.Header().Set("Docker-Distribution-Api-Version", "registry/2.0")
		w.Header().Set("ETag", `"sha256:`+digest+`"`)
	}
	controller := http.NewResponseController(w)
	var tee *streamTee
	// The store commits only bytes whose SHA-256 is the requested digest.
	object, hit, err := s.store.get(r.Context(), key, size, digest, func(_ context.Context, out io.Writer) error {
		// This guest started the fill: it receives the bytes as they arrive.
		// Its engine verifies the digest too, as it would for a direct pull.
		tee = &streamTee{store: out, open: func() io.Writer {
			headers()
			w.WriteHeader(http.StatusOK)
			return w
		}, deadline: func() { _ = controller.SetWriteDeadline(time.Now().Add(s.fillIdle)) }, flush: controller.Flush}
		get := r.Clone(context.Background())
		err := s.download(get, label, "", size, func(fetched *http.Response) error {
			if fetched.StatusCode != http.StatusOK || fetched.ContentLength != size || fetched.Header.Get("Content-Encoding") != "" {
				return &fault{reason: "upstream_identity_or_policy", status: fetched.StatusCode}
			}
			return nil
		}, tee, registryRedirect)
		if err == nil && tee.storeErr != nil {
			err = tee.storeErr
		}
		return err
	})
	return s.finishObject(w, r, token, imageTransfer, label, size, headers, object, hit, err, tee)
}
