package vzbuild

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/guestagent"
	"github.com/GomerPiles/bivouac/internal/guesttune"
	"github.com/GomerPiles/bivouac/internal/provider/vz"
	"github.com/GomerPiles/bivouac/internal/redact"
	"github.com/GomerPiles/bivouac/internal/rootnet"
	"github.com/GomerPiles/bivouac/internal/vm"
	"golang.org/x/sys/unix"
)

// settleIdle is the whole-guest idle share three consecutive samples must
// reach before a preparation boot counts as settled.
const settleIdle = 90.0

// guestExec runs one fixed argument array in the preparing guest.
type guestExec func(ctx context.Context, args []string, in io.Reader, limit int) ([]byte, error)

// Prepare clones an imported macOS baseline, applies the CI profile, lets two
// boots settle, and publishes the cleanly shut down clone as Target. It is an
// explicit host operation; the daemon never prepares images.
func Prepare(ctx context.Context, o PrepareOptions) (rep PrepareReport, result error) {
	progress := o.Progress
	if progress == nil {
		progress = io.Discard
	}
	step := func(format string, a ...any) { _, _ = fmt.Fprintf(progress, format+"\n", a...) }
	if !vm.ValidBaselineName(o.Source) || validTarget(o.Target) != nil || o.Source == o.Target {
		return rep, errors.New("prepare needs distinct valid source and target baseline names")
	}
	if o.CPU < 0 || o.CPU > 1024 || o.MemoryGB < 0 || o.MemoryGB > 1024 {
		return rep, errors.New("prepare CPU and memory must be 0 (the baseline's) or 1..1024")
	}
	if o.SettleTimeout == 0 {
		o.SettleTimeout = DefaultSettleTimeout
	}
	if o.SettleTimeout < 0 {
		return rep, errors.New("invalid settle timeout")
	}
	plan, err := guesttune.MacOS().Plan(o.Profile)
	if err != nil {
		return rep, err
	}
	rep.Plan = plan
	if err := o.Network.Validate(); err != nil {
		return rep, err
	}
	o.Network = o.Network.WithDefaults()
	if err := o.Layout.Ensure(); err != nil {
		return rep, err
	}
	f, err := openFactory(o.Layout.VMs, control.Files{Dir: o.Layout.State})
	if err != nil {
		return rep, err
	}
	defer func() { _ = f.lock.Close() }()
	f.logs = o.Layout.Logs
	if err = f.recover(ctx); err != nil {
		return rep, err
	}
	log := slog.New(slog.NewTextHandler(redact.NewWriter(os.Stderr), nil))
	for _, warning := range f.warnings {
		log.Warn("factory recovery retained state", "reason", warning)
	}
	f.archived = nil
	if err = f.advisoryTargetMode(o.Target, o.Replace || o.LiveSwap, o.LiveSwap, true); err != nil {
		return rep, err
	}
	if err = checkPrepareSource(f.store, o.Source); err != nil {
		return rep, err
	}
	exe, err := os.Executable()
	if err != nil {
		return rep, err
	}
	if err = vm.CheckEntitlement(ctx, exe); err != nil {
		return rep, err
	}
	if err = vz.CheckIsolation(ctx); err != nil {
		return rep, err
	}
	// The clone shares the source's blocks; reserve room for what two boots write.
	var space unix.Statfs_t
	if err = unix.Statfs(string(f.store), &space); err != nil {
		return rep, err
	}
	if space.Bsize <= 0 || space.Bavail < (8<<30)/uint64(space.Bsize)+1 {
		return rep, errors.New("insufficient free space: preparation reserves 8 GiB for guest writes")
	}

	var id [16]byte
	if _, err = rand.Read(id[:]); err != nil {
		return rep, err
	}
	hexID := hex.EncodeToString(id[:])
	rec := factoryRecord{Owner: factoryOwner, ID: hexID, Source: o.Source, Target: o.Target, Phase: "staging", BuildDir: ".build-" + hexID, GateDir: ".gate-" + hexID}
	if err = writeRecord(f.dir, rec); err != nil {
		return rep, err
	}
	complete := false
	defer func() {
		if complete {
			return
		}
		cleanupCtx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		saved, err := readRecord(filepath.Join(f.dir, rec.ID+".json"))
		if errors.Is(err, os.ErrNotExist) {
			return
		}
		if err == nil {
			err = f.recoverRecord(cleanupCtx, saved)
		}
		for _, archived := range f.archived {
			result = fmt.Errorf("%w; factory launch log: %s", result, archived)
		}
		result = errors.Join(result, err)
	}()
	buildDir := f.store.Dir(rec.BuildDir)
	if err = os.Mkdir(buildDir, 0700); err != nil {
		return rep, err
	}
	if rec.Build, err = fileIdentity(buildDir); err != nil {
		return rep, err
	}
	if err = writeRecord(f.dir, rec); err != nil {
		return rep, err
	}
	if err = f.store.CloneBaselineToFactory(o.Source, rec.BuildDir, o.CPU, uint64(o.MemoryGB)*1024); err != nil { //nolint:gosec // MemoryGB is checked to 0..1024.
		return rep, err
	}
	rec.Phase = "provisioning"
	if err = writeRecord(f.dir, rec); err != nil {
		return rep, err
	}
	socket, err := f.store.SocketPath(rec.BuildDir)
	if err != nil {
		return rep, err
	}
	opts := vm.RunOptions{Dir: buildDir, Input: true, AgentPort: guestagent.Port, AgentSocket: socket, RootlessNetwork: true, Network: o.Network, Machine: vm.MachineOptions{DiskSync: "full"}}

	step("booting a clone of %q to apply the profile (off: %s)", o.Source, strings.Join(plan.Off, ", "))
	err = f.prepareBoot(ctx, exe, opts, rec, func(ctx context.Context, run guestExec) error {
		uid, err := guestUID(ctx, run)
		if err != nil {
			return err
		}
		for _, c := range plan.Commands {
			if _, err := run(ctx, c.GuestArgv(), nil, 64<<10); err != nil {
				return fmt.Errorf("guest command %q failed: %w", strings.Join(c.Argv, " "), err)
			}
		}
		for _, svc := range plan.Disable {
			if _, err := run(ctx, guesttune.LaunchctlArgv(svc, uid, false), nil, 64<<10); err != nil {
				return fmt.Errorf("disabling %s failed: %w", svc, err)
			}
		}
		for _, svc := range plan.Enable {
			if _, err := run(ctx, guesttune.LaunchctlArgv(svc, uid, true), nil, 64<<10); err != nil {
				return fmt.Errorf("enabling %s failed: %w", svc, err)
			}
		}
		step("applied %d settings and %d service overrides; waiting for the guest to go idle", len(plan.Commands), len(plan.Disable)+len(plan.Enable))
		rep.Settled[0], rep.TimedOut[0], err = settle(ctx, run, o.SettleTimeout)
		return err
	})
	if err != nil {
		return rep, err
	}
	step("first boot settled in %s%s; rebooting to verify", rep.Settled[0].Round(time.Second), timedOutNote(rep.TimedOut[0]))
	if err = os.Remove(filepath.Join(buildDir, "launch.log")); err != nil {
		return rep, err
	}
	err = f.prepareBoot(ctx, exe, opts, rec, func(ctx context.Context, run guestExec) error {
		uid, err := guestUID(ctx, run)
		if err != nil {
			return err
		}
		for _, svc := range plan.Disable {
			// An unloaded service fails to print, which is the intended state.
			if out, err := run(ctx, guesttune.PrintArgv(svc, uid), nil, 256<<10); err == nil && guesttune.RunningPID(out) != 0 {
				rep.StillRunning = append(rep.StillRunning, svc.String())
			}
		}
		rep.Settled[1], rep.TimedOut[1], err = settle(ctx, run, o.SettleTimeout)
		if err != nil {
			return err
		}
		out, err := run(ctx, []string{"sw_vers", "-buildVersion"}, nil, 256)
		if err != nil {
			return err
		}
		rep.OSBuild = strings.TrimSpace(string(out))
		return nil
	})
	if err != nil {
		return rep, err
	}
	step("second boot settled in %s%s", rep.Settled[1].Round(time.Second), timedOutNote(rep.TimedOut[1]))
	if err = os.Remove(filepath.Join(buildDir, "launch.log")); err != nil {
		return rep, err
	}
	m, err := vm.ReadManifest(buildDir)
	if err != nil {
		return rep, err
	}
	m.Prepared = &vm.Prepared{Source: o.Source, ProfileSHA256: plan.SHA256(), Keep: plan.Keep, OSBuild: rep.OSBuild, BuiltAt: time.Now().UTC()}
	if err = vm.WriteManifest(buildDir, m); err != nil {
		return rep, err
	}
	if err = syncVM(buildDir); err != nil {
		return rep, err
	}
	rec.Phase = "prepared"
	if err = writeRecord(f.dir, rec); err != nil {
		return rep, err
	}
	if err = ctx.Err(); err != nil {
		return rep, err
	}
	if err = f.publishMode(&rec, o.Replace || o.LiveSwap, o.LiveSwap); err != nil {
		return rep, err
	}
	complete = true
	return rep, nil
}

func timedOutNote(timedOut bool) string {
	if timedOut {
		return " (timed out before going idle)"
	}
	return ""
}

// checkPrepareSource admits only an imported, stopped macOS runner baseline
// whose guest contract this bivouac speaks and that has passwordless sudo.
func checkPrepareSource(store vm.Store, name string) error {
	m, err := vm.ReadManifest(store.Dir(name))
	if err != nil {
		return fmt.Errorf("source baseline %q: %w", name, err)
	}
	switch {
	case m.OS != "darwin":
		return fmt.Errorf("source baseline %q is not a macOS guest", name)
	case m.Prepared != nil:
		return fmt.Errorf("source baseline %q is itself prepared; prepare from %q, the imported baseline it came from", name, m.Prepared.Source)
	case m.Guest.AgentVersion != guestagent.Version:
		return fmt.Errorf("source baseline %q has guest agent protocol %d, this bivouac needs %d", name, m.Guest.AgentVersion, guestagent.Version)
	case m.Guest.RunnerDir == "":
		return fmt.Errorf("source baseline %q has no runner directory", name)
	case !m.Guest.Sudo:
		return fmt.Errorf("source baseline %q lacks passwordless sudo; import it with --sudo when the guest allows it", name)
	}
	return nil
}

func guestUID(ctx context.Context, run guestExec) (int, error) {
	out, err := run(ctx, []string{"id", "-u"}, nil, 64)
	if err != nil {
		return 0, err
	}
	uid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || uid < 1 {
		return 0, errors.New("guest agent user has no usable uid")
	}
	return uid, nil
}

// settle waits until three consecutive whole-guest samples are at least
// settleIdle percent idle, or until timeout, which is reported, not an error.
func settle(ctx context.Context, run guestExec, timeout time.Duration) (time.Duration, bool, error) {
	start := time.Now()
	quiet := 0
	for {
		out, err := run(ctx, guesttune.TopArgv(), nil, 64<<10)
		if err != nil {
			return time.Since(start), false, fmt.Errorf("sampling guest CPU: %w", err)
		}
		idle, err := guesttune.IdlePercent(out)
		if err != nil {
			return time.Since(start), false, err
		}
		if idle >= settleIdle {
			quiet++
		} else {
			quiet = 0
		}
		if quiet == 3 {
			return time.Since(start), false, nil
		}
		if time.Since(start) >= timeout {
			return time.Since(start), true, nil
		}
		if err := ctx.Err(); err != nil {
			return time.Since(start), false, err
		}
	}
}

// prepareBoot boots the journaled candidate, runs work through its agent, then
// shuts the guest down from inside. Only a natural guest stop permits capture;
// a forced stop or timeout fails the preparation. Clean shutdown also keeps
// clones from repeating Shortcuts indexing on boot.
func (f *factory) prepareBoot(ctx context.Context, exe string, opts vm.RunOptions, rec factoryRecord, work func(context.Context, guestExec) error) (result error) {
	p, err := startVM(ctx, exe, opts)
	if err != nil {
		return err
	}
	stopped := false
	defer func() {
		if !stopped {
			result = errors.Join(result, p.stop())
		}
	}()
	run := func(ctx context.Context, args []string, in io.Reader, limit int) ([]byte, error) {
		ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		defer cancel()
		saved, err := readRecord(filepath.Join(f.dir, rec.ID+".json"))
		if err != nil || saved != rec {
			return nil, errors.New("factory ownership record differs")
		}
		if got, err := fileIdentity(opts.Dir); err != nil || got != rec.Build {
			return nil, errors.New("factory directory identity differs")
		}
		select {
		case <-p.done:
			return nil, errors.New("factory VM helper exited")
		default:
		}
		pid, err := vm.HelperPID(opts.Dir)
		if err != nil {
			return nil, err
		}
		if pid == 0 {
			return nil, guestagent.ErrUnavailable
		}
		if pid != p.cmd.Process.Pid {
			return nil, errors.New("factory VM helper identity differs")
		}
		if err = vm.ProveIsolation(opts.Dir, rootnet.PolicyID); err != nil {
			if len(args) == 1 && args[0] == "true" {
				return nil, guestagent.ErrUnavailable
			}
			return nil, err
		}
		out := &gateOutput{limit: limit}
		if err = guestagent.Run(ctx, guestagent.DialUnix(opts.AgentSocket), args, in, out); err != nil {
			return nil, err
		}
		return out.Bytes(), nil
	}
	if err = vz.WaitAgent(ctx, run, p.done, func() error { return p.err }); err != nil {
		return err
	}
	if err = work(ctx, run); err != nil {
		return err
	}
	// The command dies with the guest, so its own result says nothing.
	_, _ = run(ctx, []string{"sudo", "-n", "/sbin/shutdown", "-h", "now"}, nil, 4<<10)
	select {
	case <-p.done:
	case <-time.After(3 * time.Minute):
		return errors.New("guest did not shut down within 3 minutes")
	case <-ctx.Done():
		return ctx.Err()
	}
	stopped = true
	if p.err != nil {
		return fmt.Errorf("factory VM did not stop cleanly: %w", p.err)
	}
	return nil
}
