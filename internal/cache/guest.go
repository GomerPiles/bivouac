package cache

import (
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/net/http/httpproxy"
	"time"
)

//go:embed actions-preload.cjs
var preload string

func Preload() []byte { return []byte(preload) }

const guestConfigFile = "cache-config.json"

// PrepareGuest is called only by a provider's fixed, identity-checked guest
// helper. Capabilities arrive over the owned transport's stdin, never host staging files.
func PrepareGuest(ctx context.Context, dir string, data []byte) error {
	return prepareGuest(ctx, dir, data, guestTrust)
}

func prepareGuest(ctx context.Context, dir string, data []byte, trust func(context.Context, string) ([]byte, error)) error {
	var b Bootstrap
	if len(data) > 32<<10 || json.Unmarshal(data, &b) != nil {
		return errors.New("invalid bounded guest cache bootstrap")
	}
	u, err := url.Parse(b.URL)
	if err != nil || u.Hostname() != "127.0.0.1" {
		return errors.New("guest cache transport must use loopback")
	}
	proxy, err := NewGuestProxy(b)
	if err != nil {
		return err
	}
	proxy.Close()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for name, value := range map[string][]byte{guestConfigFile: data, "cache-preload.cjs": Preload(), "cache-ca.pem": []byte(b.CA)} {
		if err = root.WriteFile(name, value, 0o600); err != nil {
			return err
		}
	}
	if b.ReleaseProxy {
		roots, err := trust(ctx, filepath.Join(dir, "cache-ca.pem"))
		if err != nil {
			return err
		}
		if err = root.WriteFile("cache-roots.pem", roots, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func RemoveGuest(dir string) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	for _, name := range []string{guestConfigFile, "cache-preload.cjs", "cache-ca.pem", "cache-roots.pem"} {
		if err = root.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

// GuestEnvironment runs the proxy in the existing guest listener process. No
// extra daemon survives the job. Missing cache setup leaves normal downloads.
func GuestEnvironment(dir string) ([]string, func(), error) {
	data, err := os.ReadFile(filepath.Join(dir, guestConfigFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, func() {}, nil
	}
	if err != nil || len(data) > 32<<10 {
		return nil, nil, errors.New("read bounded guest cache settings")
	}
	var b Bootstrap
	if json.Unmarshal(data, &b) != nil {
		return nil, nil, errors.New("invalid guest cache settings")
	}
	values := []string{"BIVOUAC_CACHE_CONFIG=" + filepath.Join(dir, guestConfigFile), "NODE_OPTIONS=" + strings.TrimSpace(os.Getenv("NODE_OPTIONS")+` --require="`+filepath.ToSlash(filepath.Join(dir, "cache-preload.cjs"))+`"`)}
	if !b.ReleaseProxy {
		return values, func() {}, nil
	}
	proxy, err := NewGuestProxy(b)
	if err != nil {
		return nil, nil, err
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		proxy.Close()
		return nil, nil, errors.New("guest release proxy listener unavailable")
	}
	endpoint := "http://" + listener.Addr().String()
	server := &http.Server{Handler: proxy, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10, ErrorLog: log.New(io.Discard, "", 0)}
	go func() { _ = server.Serve(listener) }()
	bypass := "127.0.0.1,localhost"
	for _, host := range proxy.bypassHosts {
		if host != "127.0.0.1" && host != "localhost" {
			bypass += "," + host
		}
	}
	values = append(values, "http_proxy="+endpoint, "https_proxy="+endpoint, "HTTP_PROXY="+endpoint, "HTTPS_PROXY="+endpoint, "no_proxy="+bypass, "NO_PROXY="+bypass,
		"SSL_CERT_FILE="+filepath.Join(dir, "cache-roots.pem"), "CURL_CA_BUNDLE="+filepath.Join(dir, "cache-roots.pem"), "GIT_SSL_CAINFO="+filepath.Join(dir, "cache-roots.pem"), "NODE_EXTRA_CA_CERTS="+filepath.Join(dir, "cache-ca.pem"))
	return values, func() { _ = server.Close(); proxy.Close() }, nil
}

// ErrEngineUnavailable means engine setup failed and the engine could not be
// restored to its direct configuration either.
var ErrEngineUnavailable = errors.New("guest container engine unavailable")

// GuestContainerEngine points the guest's container engine at the bridge that
// GuestEnvironment started, when the grant caches container images. env is
// GuestEnvironment's result. The engine keeps the setting for the life of the
// disposable guest; without it, pulls go upstream directly. It reports
// whether it configured an engine.
func GuestContainerEngine(ctx context.Context, dir string, env []string) (bool, error) {
	data, err := os.ReadFile(filepath.Join(dir, guestConfigFile))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	var b Bootstrap
	if err != nil || len(data) > 32<<10 || json.Unmarshal(data, &b) != nil {
		return false, errors.New("invalid guest cache settings")
	}
	if !b.ReleaseProxy || !b.ContainerImages {
		return false, nil
	}
	var endpoint, bypass string
	for _, value := range env {
		if v, ok := strings.CutPrefix(value, "HTTPS_PROXY="); ok {
			endpoint = v
		}
		if v, ok := strings.CutPrefix(value, "NO_PROXY="); ok {
			bypass = v
		}
	}
	unit, err := engineProxyUnit(endpoint, bypass)
	if err != nil {
		return false, err
	}
	return guestEngine(ctx, dir, unit, endpoint)
}

// engineProxyUnit is a systemd drop-in that gives the engine the bridge as its
// HTTPS proxy. Only a loopback bridge URL and plain host names reach it.
func engineProxyUnit(endpoint, bypass string) ([]byte, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("invalid guest engine proxy")
	}
	if port, err := strconv.Atoi(u.Port()); err != nil || port < 1 || port > 65535 || strconv.Itoa(port) != u.Port() {
		return nil, errors.New("invalid guest engine proxy")
	}
	if bypass == "" || strings.Trim(bypass, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.,:-") != "" {
		return nil, errors.New("invalid guest engine proxy bypass")
	}
	return []byte("[Service]\nEnvironment=\"HTTPS_PROXY=" + endpoint + "\" \"NO_PROXY=" + bypass + "\"\n"), nil
}

// engineProxied reports whether docker info's effective HTTPS proxy (first
// line) and NO_PROXY (second line) send both registries through endpoint,
// using Go's own proxy matching, as dockerd does. daemon.json or flags can
// override the drop-in.
func engineProxied(info, endpoint string) bool {
	proxy, bypass, _ := strings.Cut(strings.TrimSpace(info), "\n")
	choose := (&httpproxy.Config{HTTPSProxy: strings.TrimSpace(proxy), NoProxy: strings.TrimSpace(bypass)}).ProxyFunc()
	for _, registry := range registryHosts() {
		chosen, err := choose(&url.URL{Scheme: "https", Host: registry})
		if err != nil || chosen == nil || chosen.String() != endpoint {
			return false
		}
	}
	return true
}

// engineProbe is the argv of one `docker info` read of the guest daemon at
// host: direct for a user who can reach the socket, otherwise through sudo.
func engineProbe(direct bool, host, format string) []string {
	argv := []string{"/usr/bin/docker", "--host", host, "info", "--format", format}
	if direct {
		return argv
	}
	return append([]string{"/usr/bin/sudo", "-n"}, argv...)
}

// MergeEnvironment replaces each supplied key; Windows keys are case-insensitive.
func MergeEnvironment(existing, added []string) []string {
	var result []string
	for _, value := range existing {
		key, _, _ := strings.Cut(value, "=")
		duplicate := false
		for _, replacement := range added {
			k, _, _ := strings.Cut(replacement, "=")
			if strings.EqualFold(k, key) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			result = append(result, value)
		}
	}
	return append(result, added...)
}
