//go:build linux

package cache

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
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

// engineSocket pins probes to this guest's daemon, whatever context is set.
const engineSocket = "unix:///var/run/docker.sock"

// engineSocketPath is engineSocket's file.
const engineSocketPath = "/var/run/docker.sock"

// guestEngine gives the disposable guest's Docker daemon the bridge as its
// HTTPS proxy. The daemon reads proxy settings only at start, so it restarts;
// it trusts the root that cache setup already added to the system bundle. A
// guest without Docker needs nothing. Setup succeeds only once the restarted
// daemon answers and reports endpoint as its effective HTTPS proxy: daemon.json
// or flags override the environment. On failure the drop-in is removed and
// the daemon restarted without it, under its own deadline, so pulls go
// upstream directly; ErrEngineUnavailable reports that even that failed.
func guestEngine(ctx context.Context, dir string, unit []byte, endpoint string) (bool, error) {
	if _, err := os.Stat("/usr/bin/dockerd"); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	staged := filepath.Join(dir, "cache-engine.conf")
	if err := os.WriteFile(staged, unit, 0o600); err != nil {
		return false, errors.New("stage guest engine proxy")
	}
	defer func() { _ = os.Remove(staged) }()
	run := func(ctx context.Context, args ...string) error {
		return exec.CommandContext(ctx, "/usr/bin/sudo", append([]string{"-n"}, args...)...).Run() // #nosec G204 -- Fixed argument arrays; no shell.
	}
	// Probes need only the API socket. A user in the docker group reaches it
	// directly; sudo stays for images whose user is not in the group.
	direct := unix.Access(engineSocketPath, unix.R_OK|unix.W_OK) == nil
	probe := func(ctx context.Context, format string) *exec.Cmd {
		argv := engineProbe(direct, engineSocket, format)
		return exec.CommandContext(ctx, argv[0], argv[1:]...) // #nosec G204 -- Fixed argument array; no shell.
	}
	// Setup and rollback together stay well inside the runner's readiness
	// wait; an idle Docker restart takes seconds.
	setup, cancel := context.WithTimeout(ctx, 45*time.Second)
	ok := run(setup, "/usr/bin/install", "-D", "-m", "0644", staged, engineDropIn) == nil &&
		run(setup, "/usr/bin/systemctl", "daemon-reload") == nil &&
		run(setup, "/usr/bin/systemctl", "restart", "docker.service") == nil
	if ok {
		// The effective settings are compared, never logged.
		out, err := probe(setup, "{{.HTTPSProxy}}\n{{.NoProxy}}").Output()
		ok = err == nil && engineProxied(string(out), endpoint)
	}
	cancel()
	if ok {
		return true, nil
	}
	rollback, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer cancel()
	if run(rollback, "/usr/bin/rm", "-f", engineDropIn) == nil &&
		run(rollback, "/usr/bin/systemctl", "daemon-reload") == nil &&
		run(rollback, "/usr/bin/systemctl", "restart", "docker.service") == nil &&
		probe(rollback, "{{.ID}}").Run() == nil { // The local API answers.
		return false, errors.New("configure guest engine proxy")
	}
	return false, ErrEngineUnavailable
}
