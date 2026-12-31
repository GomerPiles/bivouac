//go:build windows && amd64

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/perf"
	"github.com/GomerPiles/bivouac/internal/provider/crosvm"
	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/GomerPiles/bivouac/internal/state"
	"golang.org/x/sys/windows"
)

func idleForSetup(l paths.Layout) error {
	mode, err := (control.Files{Dir: l.State}).ReadMode()
	if err != nil || mode != control.ModeOff {
		return errors.New("wait until CI is off and the manager is stopped before starting a setup guest")
	}
	data, err := state.ReadFile(filepath.Join(l.State, "instances.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var f state.File
	if err != nil || json.Unmarshal(data, &f) != nil || f.ControllerID == "" {
		return errors.New("cannot check recorded guests before starting a setup guest")
	}
	for _, guest := range f.Instances {
		if guest == nil || !guest.Phase.Terminal() || guest.CleanupPending {
			return errors.New("wait for existing guest cleanup before starting a setup guest")
		}
	}
	return nil
}

func (w wizard) prepareExport(ctx context.Context, l paths.Layout, source config.Crosvm) (config.Crosvm, error) {
	if windows.GetCurrentProcessToken().IsElevated() {
		return source, errors.New("prepare the Linux export from a normal terminal")
	}
	if _, err := setup.Size(hostinfo.Get()); err != nil {
		return source, err
	}
	checks := (setup.WindowsGuests{Linux: true}).Preflight()
	if err := setup.ManualPrerequisite(checks); err != nil {
		return source, err
	}
	if showChecks(w.out, checks) {
		return source, errors.New("resolve the marked prerequisites before preparing Linux")
	}
	if bundledLinuxHelperSHA256 != "" {
		exe, err := os.Executable()
		if err != nil {
			return source, err
		}
		source.Helper = filepath.Join(filepath.Dir(exe), "bivouac-linux-amd64")
	}
	return w.prepareLinux(ctx, l, nil, &source)
}

func (w wizard) prepareLinux(ctx context.Context, l paths.Layout, saved *config.Config, source *config.Crosvm) (config.Crosvm, error) {
	var guest config.Crosvm
	if saved != nil {
		guest = *saved.Providers["linux"].Crosvm
		if err := resolveRuntime(ctx, l.BaselineInputs, &guest, bundledCrosvmSHA256); err != nil {
			return guest, err
		}
		if !w.on("check-linux") {
			return guest, setup.CheckLinux(guest)
		}
	}
	// A factory boot, validation or interrupted trial must never take a second
	// slot from a running manager. Save rechecks the home under the same lock.
	if err := os.MkdirAll(l.State, 0700); err != nil {
		return guest, err
	}
	lock, err := (control.Files{Dir: l.State}).Acquire()
	if err != nil {
		return guest, err
	}
	defer func() { _ = lock.Release() }()
	if err := idleForSetup(l); err != nil {
		return guest, err
	}
	if _, err := linuxSetupMemory(); err != nil {
		return guest, err
	}
	if source != nil {
		guest, err = w.buildLinux(ctx, l, *source, (*crosvmTrial).run)
		if err != nil {
			return guest, err
		}
	} else if saved == nil {
		if err := freshHome(l); err != nil {
			return guest, err
		}
		guest, err = w.linuxImage(ctx, l)
		if err != nil {
			return guest, err
		}
	}
	if err := setup.CheckLinux(guest); err != nil {
		return guest, err
	}
	_, _ = fmt.Fprintln(w.out, "Testing two Linux boots, one at a time. Setup checks SSH, GPU, networking, runner readiness and fresh guest identities without contacting GitHub for a job.")
	trial := linuxTrial(l, guest)
	if err := verifyColdBoots(ctx, &trial, (*crosvmTrial).run); err != nil {
		return guest, err
	}
	_, _ = fmt.Fprintln(w.out, "Linux is ready. Both disposable test guests were removed.")
	return guest, nil
}

func linuxReserves() crosvmTrialReserves {
	return crosvmTrialReserves{memoryMB: setup.HostReserveGB * 1024, commitMB: 2048}
}

// Only the first Ubuntu boot benefits from extra memory. Preserve the live
// Windows reserve and size down to the same minimum used for validation.
func linuxProvisionMemory(s perf.Sample) (int, error) {
	if s.Commit == nil {
		return 0, errors.New("cannot check Windows commit headroom for Linux preparation")
	}
	reserves := linuxReserves()
	for _, mib := range []uint64{4096, 3072, 2048} {
		if reserves.allows(s, mib) {
			return int(mib), nil // #nosec G115 -- Fixed choices up to 4096 MiB.
		}
	}
	return 0, fmt.Errorf("preparing Linux needs %d MiB available RAM and %d MiB commit headroom. Currently %d and %d MiB. Close other applications and retry", reserves.memoryMB+2048, reserves.commitMB+2048, s.AvailableBytes>>20, s.Commit.HeadroomBytes()>>20)
}

func linuxSetupMemory() (int, error) {
	s, err := perf.NewSampler("").Sample()
	if err != nil {
		return 0, err
	}
	return linuxProvisionMemory(s)
}

func reportLinuxMemory(out io.Writer) {
	s, err := perf.NewSampler("").Sample()
	if err != nil {
		_, _ = fmt.Fprintln(out, "Linux setup    Cannot sample Windows memory. Setup will check again before preparing Linux.")
		return
	}
	mib, err := linuxProvisionMemory(s)
	if err != nil {
		_, _ = fmt.Fprintln(out, "Linux setup   ", err)
		return
	}
	_, _ = fmt.Fprintf(out, "Linux setup    %d MiB RAM available, %d MiB commit headroom. Ubuntu can use %d MiB for preparation, leaving at least %d GiB available for Windows.\n", s.AvailableBytes>>20, s.Commit.HeadroomBytes()>>20, mib, setup.HostReserveGB)
}

func linuxTrial(l paths.Layout, guest config.Crosvm) crosvmTrial {
	guest.GPU = true
	opts := linuxOptions("setup", newID()+newID(), guest)
	opts.Root = filepath.Join(l.VMs, "setup-instances")
	return crosvmTrial{options: opts, setup: true, cpu: 2, memoryMB: 2048, reserves: linuxReserves(),
		ssh: crosvm.SSHOptions{User: guest.User, Key: guest.SSHKey, Helper: guest.Helper, RequirePrepared: true, StateDir: filepath.Join(l.VMs, "setup-ssh")}}
}

func verifyColdBoots(ctx context.Context, trial *crosvmTrial, run func(*crosvmTrial, context.Context, io.Writer) error) error {
	var first map[string]string
	for i := range 2 {
		trial.identity = nil
		if err := run(trial, ctx, io.Discard); err != nil {
			return fmt.Errorf("failed Linux test boot %d: %w", i+1, err)
		}
		for _, key := range []string{"machine_id_sha256", "ssh_host_key_sha256"} {
			id := trial.identity[key]
			if id == "" || strings.EqualFold(id, first[key]) {
				return errors.New("fresh Linux machine and SSH host identities could not be verified. Rebuild the image")
			}
		}
		first = trial.identity
	}
	return nil
}

func (w *wizard) poolLinux(path string, p setup.Pool) error {
	if p.LinuxSHA256 == "" || w.flags["linux-source"] != "" || w.flags["linux"] != "" && !linuxZIP(w.flags["linux"]) {
		return nil
	}
	if pin := w.flags["linux-sha256"]; pin != "" && !strings.EqualFold(pin, p.LinuxSHA256) {
		return errors.New("--linux-sha256 differs from the trusted pool file")
	}
	w.poolDigest = p.LinuxSHA256
	if w.flags["linux"] == "" {
		zip := filepath.Join(filepath.Dir(path), "bivouac-linux.zip")
		if info, err := os.Stat(zip); err == nil && info.Mode().IsRegular() {
			w.flags["linux"] = zip
			_, _ = fmt.Fprintln(w.out, "Found bivouac-linux.zip beside the pool file. Setup will verify its SHA-256 before running the bundled Linux tools.")
		}
	}
	if linuxZIP(w.flags["linux"]) {
		w.flags["linux-sha256"] = w.poolDigest
	}
	return w.checkLinuxFlags(w.flags["linux"])
}

func (w wizard) linuxImage(ctx context.Context, l paths.Layout) (config.Crosvm, error) {
	var guest config.Crosvm
	source := w.flags["linux-source"]
	path := w.flags["linux"]
	if source == "" && path == "" {
		_, _ = fmt.Fprintln(w.out, `Prepare Linux
  ubuntu  Download Ubuntu Server 24.04 LTS for general CI (recommended).
          Create a local SSH key and install Git, Docker and the GitHub runner.
          The release ZIP includes the VM tools. Preparation needs internet access.
  cloud   Use your own pinned Ubuntu 24.04 cloud image, kernel and initrd.
  build   Prepare an existing generic runner disk from native options.
  file    Enter a prepared ZIP, HTTPS URL, bivouac-linux.json or options path
          for faster setup with an existing image and matching SSH key.
Use trusted inputs only. Setup will run disposable guests.`)
		var err error
		path, err = w.ask("Linux choice or image path", "ubuntu")
		if err != nil {
			return guest, err
		}
		if strings.EqualFold(path, "file") {
			path, err = w.ask("Trusted prepared image path or URL", "bivouac-linux.zip")
			if err != nil {
				return guest, err
			}
		}
		if strings.EqualFold(path, "cloud") {
			w.flags["linux-cloud"], err = w.ask("Trusted cloud image manifest", "cloud.json")
			if err != nil {
				return guest, err
			}
			path = "ubuntu"
		}
		if strings.EqualFold(path, "build") {
			if w.flags["linux-sha256"] != "" {
				return guest, errors.New("omit --linux-sha256 when building from a source")
			}
			path = ""
			source, err = w.ask("Trusted Crosvm source options", "native-options.json")
			if err != nil {
				return guest, err
			}
		}
	}
	if err := w.checkLinuxFlags(path); err != nil {
		return guest, err
	}
	var err error
	switch {
	case strings.EqualFold(path, "ubuntu"):
		return w.cloudLinux(ctx, l)
	case linuxZIP(path):
		guest, err = w.installLinuxZIP(ctx, path, l.BaselineInputs)
	case portableLinux(path):
		guest, err = w.linuxManifest(path)
	default:
		if source != "" {
			path = source
		}
		guest, err = w.linuxOptionsFile(path)
	}
	if err != nil {
		return guest, err
	}
	guest.Root = filepath.Join(l.VMs, "linux")
	guest.GPU = true
	guest.SSHKey, err = w.value("ssh-key", "Absolute path to the dedicated SSH key authorized by this image", "")
	if err != nil {
		return guest, err
	}
	if source != "" {
		return w.buildLinux(ctx, l, guest, (*crosvmTrial).run)
	}
	return guest, nil
}

func (w wizard) installLinuxZIP(ctx context.Context, path, parent string) (config.Crosvm, error) {
	var guest config.Crosvm
	pin := w.poolDigest
	var err error
	if pin == "" {
		pin, err = w.value("linux-sha256", "Trusted SHA-256 from the host that created the ZIP", "")
	}
	if err != nil {
		return guest, err
	}
	if b, err := hex.DecodeString(pin); err != nil || len(b) != sha256.Size {
		return guest, errors.New("expected a 64-digit hexadecimal Linux ZIP SHA-256")
	}
	if strings.Contains(path, "://") {
		_, _ = fmt.Fprintln(w.out, "Fetching the pinned Linux ZIP. Keep the host awake until setup completes.")
		path, err = setup.FetchLinux(ctx, path, pin, parent)
	} else {
		path, err = filepath.Abs(path)
	}
	if err != nil {
		return guest, err
	}
	_, _ = fmt.Fprintln(w.out, "Verifying and installing the Linux disk and runtime. This can take several minutes.")
	return setup.UnpackLinux(ctx, path, pin, filepath.Join(parent, "linux"))
}

func (w wizard) linuxManifest(path string) (config.Crosvm, error) {
	var guest config.Crosvm
	path, err := filepath.Abs(path)
	if err != nil {
		return guest, err
	}
	data, err := readSetupFile(path, 256<<10)
	if err != nil {
		return guest, errors.New("cannot read bivouac-linux.json")
	}
	_, _ = fmt.Fprintln(w.out, "Verifying the Linux disk and runtime. This may take several minutes.")
	return setup.ImportLinux(data, filepath.Dir(path))
}

func (w wizard) linuxOptionsFile(path string) (config.Crosvm, error) {
	var guest config.Crosvm
	o, err := readCrosvmOptions(path)
	if err != nil {
		return guest, err
	}
	// Never adopt the source machine's controller or disposable instance root.
	guest = config.Crosvm{CloudRoot: o.CloudRoot, Binary: o.Binary, BinarySHA256: o.BinarySHA256, GfxstreamSHA256: o.GfxstreamSHA256, QemuImg: o.QemuImg, BaselineName: o.BaselineName, Baseline: o.Baseline, Kernel: o.Kernel, KernelSHA256: o.KernelSHA256, Initrd: o.Initrd, InitrdSHA256: o.InitrdSHA256}
	var helper string
	if bundledLinuxHelperSHA256 != "" {
		exe, err := os.Executable()
		if err != nil {
			return guest, err
		}
		helper = filepath.Join(filepath.Dir(exe), "bivouac-linux-amd64")
	}
	guest.Helper, err = w.value("linux-helper", "Absolute path to the Linux guest helper", helper)
	if err != nil {
		return guest, err
	}
	guest.User, err = w.value("linux-user", "Linux account configured in this image", "ciuser")
	return guest, err
}
