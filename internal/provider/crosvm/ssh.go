package crosvm

import (
	"context"
	"debug/elf"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/cache"
	"github.com/GomerPiles/bivouac/internal/command"
	"github.com/GomerPiles/bivouac/internal/diag"
	"github.com/GomerPiles/bivouac/internal/linuxguest"
	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/runner"
	"github.com/GomerPiles/bivouac/internal/winhost"
)

type SSHOptions struct {
	StateDir, Helper, Key, User string
	RequirePrepared             bool
}
type SSHGuest struct {
	opts         SSHOptions
	ssh, scp     string
	commands     guestCommands
	helperSHA256 string
	cache        *cache.Service
}

func (g *SSHGuest) SetCache(service *cache.Service) { g.cache = service }

// PrepareCache uses an existing verified guest binding; no runner credential
// is involved. StartRunner falls back only after removing a partial adapter.
func (g *SSHGuest) PrepareCache(ctx context.Context, r Record) error {
	if g.cache == nil {
		return nil
	}
	bootstrap, err := g.cache.AttachSSH(ctx, r.Name, cache.SSHBinding{Address: net.JoinHostPort("127.0.0.1", strconv.Itoa(r.SSHPort)), User: g.opts.User, KeyFile: g.opts.Key, KnownHosts: filepath.Join(g.opts.StateDir, r.Meta.InstanceID+".known_hosts")})
	if err != nil {
		return err
	}
	defer clear(bootstrap)
	_, err = g.command(ctx, r, "cache-setup", bootstrap)
	return err
}

func NewSSHGuest(opts SSHOptions) (*SSHGuest, error) {
	if !filepath.IsAbs(opts.StateDir) || strings.ContainsAny(opts.StateDir, "\"\r\n") {
		return nil, errors.New("invalid Linux SSH guest options")
	}
	ssh, scp, err := winhost.OpenSSH()
	if err != nil {
		return nil, err
	}
	fingerprint, err := opts.checkFiles()
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(opts.StateDir, 0o700); err != nil {
		return nil, err
	}
	return &SSHGuest{opts: opts, ssh: ssh, scp: scp, commands: command.Native{}, helperSHA256: fingerprint}, nil
}

func (opts SSHOptions) checkFiles() (string, error) {
	if !filepath.IsAbs(opts.Helper) || !identifier(opts.User, 32) {
		return "", errors.New("invalid Linux SSH guest options")
	}
	if !filepath.IsAbs(opts.Key) {
		return "", errors.New("linux SSH key path must be absolute")
	}
	keyInfo, err := os.Stat(opts.Key)
	if err != nil || !keyInfo.Mode().IsRegular() || keyInfo.Size() == 0 {
		return "", errors.New("dedicated Linux guest SSH key is unavailable")
	}
	helper, err := elf.Open(opts.Helper)
	if err != nil {
		return "", errors.New("linux helper is not a readable ELF binary")
	}
	defer func() { _ = helper.Close() }()
	if helper.Class != elf.ELFCLASS64 || helper.Machine != elf.EM_X86_64 || helper.Type != elf.ET_EXEC {
		return "", errors.New("linux helper must be the matching static Linux/amd64 executable")
	}
	for _, p := range helper.Progs {
		if p.Type == elf.PT_INTERP {
			return "", errors.New("linux helper must not require a dynamic loader")
		}
	}
	return linuxguest.HelperSHA256(opts.Helper)
}

// Forget removes the instance's pinned host key once its VM is deleted.
func (g *SSHGuest) Forget(instanceID string) error {
	return ForgetHostKeys(g.opts.StateDir, instanceID)
}

// ForgetHostKeys removes the per-instance known_hosts files under stateDir.
func ForgetHostKeys(stateDir, instanceID string) error {
	if !validID(instanceID) {
		return provider.ErrNotOwned
	}
	for _, name := range []string{instanceID + ".known_hosts", instanceID + ".known_hosts.old"} {
		if err := os.Remove(filepath.Join(stateDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func (g *SSHGuest) arguments(r Record, scp bool) ([]string, error) {
	id := r.Meta.InstanceID
	if !validID(id) || !strings.HasPrefix(r.Name, "bivouac-") || r.SSHPort < 1024 || r.SSHPort > 65535 {
		return nil, provider.ErrNotOwned
	}
	file := filepath.Join(g.opts.StateDir, id+".known_hosts")
	strict := "yes"
	if _, err := os.Lstat(file); errors.Is(err, os.ErrNotExist) {
		strict = "accept-new"
	} else if err != nil {
		return nil, err
	}
	return g.sshArgs(r, scp, file, strict), nil
}

func (g *SSHGuest) sshArgs(r Record, scp bool, file, strict string) []string {
	flag := "-p"
	if scp {
		flag = "-P"
	}
	// OpenSSH parses -o as ssh_config even though the entire option is one argv.
	file = strings.ReplaceAll(filepath.ToSlash(file), "%", "%%")
	return []string{"-F", "NUL", flag, strconv.Itoa(r.SSHPort), "-i", g.opts.Key, "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
		"-o", "PreferredAuthentications=publickey", "-o", "PasswordAuthentication=no", "-o", "KbdInteractiveAuthentication=no",
		"-o", "GlobalKnownHostsFile=NUL", "-o", "UserKnownHostsFile=\"" + file + "\"", "-o", "StrictHostKeyChecking=" + strict, "-o", "ConnectTimeout=10"}
}
func (g *SSHGuest) command(ctx context.Context, r Record, mode string, input []byte) ([]byte, error) {
	switch mode {
	case "image-identity", "boot-report", "seed-jit", "launch", "status", "cancel", "diagnostics", "cache-setup", "cache-remove":
	default:
		return nil, errors.New("invalid fixed Linux guest operation")
	}
	args, err := g.arguments(r, false)
	if err != nil {
		return nil, err
	}
	args = append(args, g.opts.User+"@127.0.0.1", linuxguest.RuntimeHelper, "guest", "linux", mode)
	if input != nil {
		return g.commands.Input(ctx, g.ssh, args, input)
	}
	limit := 1 << 20
	if mode == "diagnostics" {
		limit = 45 << 20
	}
	return g.commands.OutputLimit(ctx, g.ssh, args, limit)
}

func (g *SSHGuest) Ready(ctx context.Context, r Record) error {
	return g.ready(ctx, r, g.opts.RequirePrepared)
}

func (g *SSHGuest) probeHelper(ctx context.Context, r Record) ([]byte, error) {
	args, err := g.arguments(r, false)
	if err != nil {
		return nil, err
	}
	probe := func(ctx context.Context, args []string) ([]byte, error) {
		args = append(args, g.opts.User+"@127.0.0.1", "/bin/sh", "-s")
		return g.commands.Input(ctx, g.ssh, args, []byte(linuxguest.PreparedHelperProbe))
	}
	file := filepath.Join(g.opts.StateDir, r.Meta.InstanceID+".known_hosts")
	if _, err := os.Lstat(file); r.Seed == "" || !errors.Is(err, os.ErrNotExist) {
		return probe(ctx, args)
	}
	// sshd can answer before cloud-init has created the account and finished
	// replacing host keys. Commit the first authenticated probe's key only.
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	for {
		f, err := os.CreateTemp(g.opts.StateDir, ".first-boot-*")
		if err != nil {
			return nil, err
		}
		tmp := f.Name()
		if err := f.Close(); err != nil {
			_ = os.Remove(tmp)
			return nil, err
		}
		result, err := probe(ctx, g.sshArgs(r, false, tmp, "accept-new"))
		if err == nil {
			if info, e := os.Lstat(tmp); e != nil || !info.Mode().IsRegular() || info.Size() == 0 || os.Link(tmp, file) != nil {
				err = errors.New("could not pin Ubuntu SSH host key")
			}
		}
		_ = os.Remove(tmp)
		var failure provider.TransportFailure
		if !errors.As(err, &failure) || (!failure.Retryable() && failure != provider.SSHAuthentication) {
			return result, err
		}
		select {
		case <-ctx.Done():
			return nil, errors.Join(ctx.Err(), err)
		case <-time.After(time.Second):
		}
	}
}

func (g *SSHGuest) ready(ctx context.Context, r Record, preparedOnly bool) (result error) {
	started := time.Now()
	reused := false
	defer func() { logStartup(r.Name, "bootstrap", started, result, "helper_reused", reused) }()
	probeStart := time.Now()
	probe, err := g.probeHelper(ctx, r)
	logStartup(r.Name, "helper_check", probeStart, err)
	if err != nil {
		return err
	}
	if r.Seed != "" && string(probe) != "absent\n" {
		return errors.New("use a fresh cloud image without a prepared helper for Ubuntu provisioning")
	}
	var args []string
	helperPath := "./bivouac-guest"
	if linuxguest.HelperMatches(probe, g.helperSHA256) {
		helperPath = linuxguest.PreparedHelper
		reused = true
	} else {
		if preparedOnly {
			return errors.New("prepared image helper reuse was not proven")
		}
		if linuxguest.PreparedHelperFingerprint(probe) != "" {
			slog.Warn("prepared Linux helper differs; uploading selected helper", "instance", r.Name)
		}
		stageStart := time.Now()
		args, err = g.arguments(r, true)
		if err != nil {
			return err
		}
		args = append(args, g.opts.Helper, g.opts.User+"@127.0.0.1:bivouac-guest")
		_, err = g.commands.Output(ctx, g.scp, args)
		logStartup(r.Name, "helper_upload", stageStart, err)
		if err != nil {
			return err
		}
		args, err = g.arguments(r, false)
		if err != nil {
			return err
		}
		args = append(args, g.opts.User+"@127.0.0.1", "/usr/bin/chmod", "700", "bivouac-guest")
		if _, err = g.commands.Output(ctx, g.ssh, args); err != nil {
			return err
		}
		if r.Seed != "" {
			args, err = g.arguments(r, false)
			if err != nil {
				return err
			}
			args = append(args, g.opts.User+"@127.0.0.1", "/usr/bin/sha256sum", "bivouac-guest")
			digest, err := g.commands.OutputLimit(ctx, g.ssh, args, 128)
			if err != nil || string(digest) != g.helperSHA256+"  bivouac-guest\n" {
				return errors.New("uploaded Ubuntu helper digest differs")
			}
			args, err = g.arguments(r, false)
			if err != nil {
				return err
			}
			args = append(args, g.opts.User+"@127.0.0.1", "/usr/bin/sudo", "-n", "./bivouac-guest", "guest", "linux", "provision-cloud")
			stage, err := g.commands.OutputLimit(ctx, g.ssh, args, 128)
			if err != nil {
				return errors.New("could not run Ubuntu provisioning over SSH")
			}
			if err := linuxguest.CloudResult(stage); err != nil {
				return err
			}
		}
	}
	cfg := linuxguest.GuestConfig{Profile: linuxguest.Crosvm, Name: r.Name, ControllerID: r.Meta.ControllerID, RunnerDir: linuxguest.RunnerBase, GPU: r.GPU}
	if archive, ok := runner.FromContext(ctx); ok {
		args, err := g.arguments(r, false)
		if err != nil {
			return err
		}
		args = append(args, g.opts.User+"@127.0.0.1", helperPath, "guest", "linux", "runner-capability")
		reply, err := g.commands.OutputLimit(ctx, g.ssh, args, 128)
		var exit *command.ExitError
		if err != nil && !errors.As(err, &exit) {
			return err
		}
		if err != nil || string(reply) != linuxguest.RunnerCapability {
			return runner.IncompatibleHelper{}
		}
		start := time.Now()
		err = linuxguest.DeliverRunner(archive, func(input io.Reader) ([]byte, error) {
			args, err := g.arguments(r, false)
			if err != nil {
				return nil, err
			}
			args = append(args, g.opts.User+"@127.0.0.1", helperPath, "guest", "linux", "install-runner")
			return g.commands.InputStream(ctx, g.ssh, args, input, 128)
		})
		logStartup(r.Name, "runner_install", start, err)
		if err != nil {
			return err
		}
		cfg.RunnerDir = linuxguest.ManagedRunnerDir
	}
	data, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	args, err = g.arguments(r, false)
	if err != nil {
		return err
	}
	args = append(args, g.opts.User+"@127.0.0.1", helperPath, "guest", "linux", "prepare")
	stageStart := time.Now()
	data, err = g.commands.Input(ctx, g.ssh, args, data)
	if err != nil {
		logStartup(r.Name, "guest_prepare", stageStart, err)
		return err
	}
	prepared, err := linuxguest.DecodeGuestPreparation(data, cfg, preparedOnly)
	logStartup(r.Name, "guest_prepare", stageStart, err)
	if err != nil {
		return err
	}
	logStartup(r.Name, "guest_prepare_details", stageStart, nil, "dns_ms", prepared.DNSMS, "helper_install_ms", prepared.HelperInstallMS, "guest_total_ms", prepared.TotalMS, "dns_reused", prepared.DNSReused, "dns_profile_changed", prepared.DNSProfileChanged, "dns_resolver_changed", prepared.DNSResolverChanged, "block_queue", prepared.BlockQueue, "volatile_journal", prepared.VolatileJournal, "scratch_disk", prepared.ScratchDisk, "scratch_ms", prepared.ScratchMS)
	return nil
}
func (g *SSHGuest) StartRunner(ctx context.Context, r Record, jit []byte) error {
	if len(jit) == 0 || len(jit) > 128<<10 {
		return errors.New("invalid bounded JIT input")
	}
	if g.cache != nil {
		stageStarted := time.Now()
		cacheErr := g.PrepareCache(ctx, r)
		logStartup(r.Name, "cache_setup", stageStarted, cacheErr)
		if cacheErr != nil {
			g.cache.GuestUnavailable(r.Name)
			g.cache.Revoke(r.Name)
			if _, err := g.command(ctx, r, "cache-remove", nil); err != nil {
				return errors.New("remove incomplete Linux guest cache adapter")
			}
		}
	}
	stageStarted := time.Now()
	_, seedErr := g.command(ctx, r, "seed-jit", jit)
	logStartup(r.Name, "jit_delivery", stageStarted, seedErr)
	if err := seedErr; err != nil {
		return err
	}
	stageStarted = time.Now()
	_, err := g.command(ctx, r, "launch", nil)
	logStartup(r.Name, "listener_launch", stageStarted, err)
	return err
}
func (g *SSHGuest) StopRunner(ctx context.Context, r Record) error {
	_, err := g.command(ctx, r, "cancel", nil)
	return err
}
func (g *SSHGuest) RunnerStatus(ctx context.Context, r Record) (provider.RunnerStatus, error) {
	data, err := g.command(ctx, r, "status", nil)
	if err != nil {
		return provider.RunnerStatus{}, err
	}
	var result provider.RunnerStatus
	if json.Unmarshal(data, &result) != nil {
		return result, errors.New("invalid bounded Linux runner status")
	}
	switch result.State {
	case provider.RunnerAbsent, provider.RunnerStarting, provider.RunnerListening, provider.RunnerRunning, provider.RunnerExited:
		return result, nil
	}
	return provider.RunnerStatus{}, errors.New("unknown Linux runner state")
}
func (g *SSHGuest) CollectDiagnostics(ctx context.Context, r Record, destination string) error {
	data, err := g.command(ctx, r, "diagnostics", nil)
	if err != nil {
		return err
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(decoded) > 32<<20 {
		return errors.New("invalid bounded Linux diagnostic stream")
	}
	dir, err := winhost.PrivateDirectory(g.opts.StateDir)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, "diagnostics.zip")
	defer func() { _ = os.Remove(path); _ = os.Remove(dir) }()
	if err := os.WriteFile(path, decoded, 0o600); err != nil {
		return err
	}
	return diag.ExtractGuestArchive(path, destination)
}

// ExercisePreparedImage is an explicit credential-free factory trial, never a
// production readiness step. Its caller must still prove current native ownership.
func (g *SSHGuest) prepareImage(ctx context.Context, r Record) error {
	b, err := g.command(ctx, r, "image-identity", nil)
	if err != nil {
		return err
	}
	var cfg linuxguest.GuestConfig
	if len(b) > 4096 || json.Unmarshal(b, &cfg) != nil || cfg.Profile != linuxguest.Crosvm || cfg.Name != r.Name || cfg.ControllerID != r.Meta.ControllerID || len(cfg.BootID) != 36 {
		return errors.New("image trial identity differs")
	}
	request := linuxguest.ImagePreparationRequest{Profile: linuxguest.Crosvm, Name: cfg.Name, ControllerID: cfg.ControllerID, BootID: cfg.BootID, HelperSHA256: g.helperSHA256}
	input, err := json.Marshal(request)
	if err != nil {
		return err
	}
	args, err := g.arguments(r, false)
	if err != nil {
		return err
	}
	args = append(args, g.opts.User+"@127.0.0.1", "/usr/bin/sudo", "-n", linuxguest.RuntimeHelper, "guest", "linux", "prepare-image")
	b, err = g.commands.Input(ctx, g.ssh, args, input)
	if err != nil {
		return err
	}
	_, err = linuxguest.DecodePreparedImage(b, linuxguest.Crosvm, g.helperSHA256)
	if err != nil {
		return err
	}
	return nil
}

//go:embed gpu_probe.sh
var gpuProbe string

// ExerciseGPU runs only in an unregistered validation clone. Never forward
// guest output, including compiler and driver diagnostics, to the host log.
func (g *SSHGuest) ExerciseGPU(ctx context.Context, r Record) error {
	if !r.GPU {
		return errors.New("GPU unavailable in validation record")
	}
	args, err := g.arguments(r, false)
	if err != nil {
		return err
	}
	args = append(args, g.opts.User+"@127.0.0.1", "/bin/bash", "-s")
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	out, err := g.commands.Input(ctx, g.ssh, args, []byte(gpuProbe))
	if err != nil {
		if exit, ok := errors.AsType[*command.ExitError](err); ok {
			switch exit.Code {
			case 101:
				return errors.New("hardware gfxstream adapter unavailable")
			case 102:
				return errors.New("gfxstream device lost")
			case 103:
				return errors.New("gfxstream WebGPU operation failed")
			case 104:
				return errors.New("incorrect gfxstream compute result")
			case 105:
				return errors.New("gfxstream mapped process exit not confirmed")
			}
		}
		return errors.Join(errors.New("gfxstream GPU validation failed"), err)
	}
	if string(out) != "gfxstream-readback-ok\n" {
		return errors.New("gfxstream GPU readback not confirmed")
	}
	return nil
}

func (g *SSHGuest) ExercisePreparedImage(ctx context.Context, r Record) error {
	if err := g.prepareImage(ctx, r); err != nil {
		return err
	}
	// Same-boot exercise only; publication uses a separate clean capture path.
	return g.ready(ctx, r, true)
}

// PrepareImageAndShutdown is factory-only: it removes bootstrap state before
// dispatching a nonblocking clean guest shutdown. The caller must independently
// confirm natural native exit and absence before reading the disk.
func (g *SSHGuest) PrepareImageAndShutdown(ctx context.Context, r Record) error {
	if err := g.prepareImage(ctx, r); err != nil {
		return err
	}
	args, err := g.arguments(r, false)
	if err != nil {
		return err
	}
	args = append(args, g.opts.User+"@127.0.0.1", "/usr/bin/sudo", "-n", "/usr/bin/systemd-run", "--quiet", "--collect", "--unit=bivouac-image-poweroff", "--on-active=3s", "--timer-property=AccuracySec=100ms", "/usr/bin/systemctl", "poweroff")
	_, err = g.commands.Output(ctx, g.ssh, args)
	return err
}

func (g *SSHGuest) BootReport(ctx context.Context, r Record) (map[string]uint64, error) {
	b, err := g.command(ctx, r, "boot-report", nil)
	if err != nil {
		return nil, err
	}
	var result map[string]uint64
	if len(b) > 1024 || json.Unmarshal(b, &result) != nil {
		return nil, errors.New("invalid bounded Linux boot report")
	}
	for key := range result {
		switch key {
		case "ssh_active_us", "docker_active_us", "network_wait_active_us", "cloud_init_active_us":
		default:
			return nil, errors.New("unknown Linux boot observation")
		}
	}
	return result, nil
}

func (g *SSHGuest) HelperSHA256() string { return g.helperSHA256 }

// CloneIdentity returns only public hashes for an explicit cold-boot test. The
// machine ID itself and all private SSH key files remain inside the guest.
func (g *SSHGuest) CloneIdentity(ctx context.Context, r Record) (map[string]string, error) {
	args, err := g.arguments(r, false)
	if err != nil {
		return nil, err
	}
	args = append(args, g.opts.User+"@127.0.0.1", "/bin/sh", "-s")
	const script = `set -eu
n=$(/usr/bin/wc -c < /etc/machine-id)
case "$n" in 32|33) ;; *) exit 1;; esac
exec /usr/bin/sha256sum -- /etc/machine-id /etc/ssh/ssh_host_ed25519_key.pub
`
	b, err := g.commands.Input(ctx, g.ssh, args, []byte(script))
	if err != nil {
		return nil, err
	}
	if len(b) > 512 {
		return nil, errors.New("clone identity report exceeds bound")
	}
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 {
		return nil, errors.New("invalid clone identity report")
	}
	result := map[string]string{}
	for i, path := range []string{"/etc/machine-id", "/etc/ssh/ssh_host_ed25519_key.pub"} {
		hash, actual, ok := strings.Cut(lines[i], "  ")
		if !ok || !digest(hash) || actual != path {
			return nil, errors.New("invalid clone identity fingerprint")
		}
		key := "machine_id_sha256"
		if i == 1 {
			key = "ssh_host_key_sha256"
		}
		result[key] = hash
	}
	return result, nil
}
