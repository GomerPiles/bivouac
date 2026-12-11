//go:build linux

package cache

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

func guestTrust(ctx context.Context, caFile string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if exec.CommandContext(ctx, "/usr/bin/sudo", "-n", "/usr/bin/install", "-m", "0644", caFile, "/usr/local/share/ca-certificates/bivouac-guest-cache.crt").Run() != nil ||
		exec.CommandContext(ctx, "/usr/bin/sudo", "-n", "/usr/sbin/update-ca-certificates").Run() != nil {
		return nil, errors.New("install disposable guest proxy trust")
	}
	return os.ReadFile("/etc/ssl/certs/ca-certificates.crt")
}

const engineDropIn = "/etc/systemd/system/docker.service.d/bivouac-cache.conf"

// guestEngine gives the disposable guest's Docker daemon the bridge as its
// HTTPS proxy. The daemon reads proxy settings only at start, so it restarts;
// it trusts the root that cache setup already added to the system bundle. A
// guest without Docker needs nothing. On failure the drop-in is removed and
// the daemon restarted without it, so pulls go upstream directly.
func guestEngine(ctx context.Context, dir string, unit []byte) (bool, error) {
	if _, err := os.Stat("/usr/bin/dockerd"); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	staged := filepath.Join(dir, "cache-engine.conf")
	if err := os.WriteFile(staged, unit, 0o600); err != nil {
		return false, errors.New("stage guest engine proxy")
	}
	defer func() { _ = os.Remove(staged) }()
	run := func(args ...string) error {
		return exec.CommandContext(ctx, "/usr/bin/sudo", append([]string{"-n"}, args...)...).Run() // #nosec G204 -- Fixed argument arrays; no shell.
	}
	if run("/usr/bin/install", "-D", "-m", "0644", staged, engineDropIn) == nil &&
		run("/usr/bin/systemctl", "daemon-reload") == nil &&
		run("/usr/bin/systemctl", "restart", "docker.service") == nil {
		return true, nil
	}
	_ = run("/usr/bin/rm", "-f", engineDropIn)
	_ = run("/usr/bin/systemctl", "daemon-reload")
	_ = run("/usr/bin/systemctl", "restart", "docker.service")
	return false, errors.New("configure guest engine proxy")
}
