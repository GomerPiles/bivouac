//go:build windows && amd64

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/secret"
	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/GomerPiles/bivouac/internal/vmhost"
	"golang.org/x/sys/windows"
)

const setupHelp = `  setup [--pool FILE] configure a Windows x64 host
  setup --runners windows|linux|both  choose jobs for this PC (default both)
  setup --help        show all setup choices and a non-interactive example
  setup --windows hcs use a prepared Windows image instead of Sandbox
  setup --plan        check Windows prerequisites without making changes
  setup --check-runtime  verify packaged tools without starting a guest
  setup --check-sandbox  test an offline Windows guest without joining a pool
  setup --check-linux    prepare and test Linux without joining a pool
  setup --pack-linux ZIP export a private Linux bundle from a configured host
  setup --export-pool FILE  save shared pool settings without credentials
  setup --export-linux DIR  hash prepared Linux assets for transfer
`

func setupCmd(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) > 0 && (args[0] == repairWindows || args[0] == repairSandbox || args[0] == installHost) {
		return setupAdmin(ctx, args)
	}
	w, err := parseWizard(args, in, out)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	if w.on("check-runtime") {
		if bundledCrosvmSHA256 == "" {
			return errors.New("this build omits the Linux runtime. Extract the Windows x64 release ZIP")
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		dir := filepath.Dir(exe)
		if err = verifyBundle(dir, setup.WindowsGuests{Windows: "hcs", Linux: true}); err != nil {
			return err
		}
		if err = setup.VerifyRuntime(ctx, filepath.Join(dir, setup.RuntimeFolder, bundledCrosvmSHA256), bundledCrosvmSHA256); err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, "Verified the VM host, Linux helper, Crosvm, gfxstream, qemu-img and adjacent DLLs.")
		return err
	}
	export, assets, poolPath := w.flags["export-pool"], w.flags["export-linux"], w.flags["pool"]
	pack := w.flags["pack-linux"]
	if export != "" || assets != "" || pack != "" {
		layout, err := paths.Resolve()
		if err != nil {
			return err
		}
		if export != "" && assets == "" && pack == "" {
			return exportPoolFile(layout, export, out)
		}
		c, err := config.Load(layout.Config)
		if err != nil {
			return errors.New("cannot load the source config. Check BIVOUAC_HOME and run bivouac config validate")
		}
		var pool setup.Pool
		if export != "" {
			if pack != "" {
				dst, err := filepath.Abs(pack)
				profile, profileErr := filepath.Abs(export)
				if err != nil || profileErr != nil || strings.EqualFold(dst, profile) {
					return errors.New("choose different paths for the pool file and Linux ZIP")
				}
			}
			pool, err = setup.PoolFromConfig(c)
			if err != nil {
				return err
			}
			if _, err := os.Lstat(export); !errors.Is(err, os.ErrNotExist) {
				return errors.New("choose a new pool file destination")
			}
			if dir, err := os.Stat(filepath.Dir(export)); err != nil || !dir.IsDir() {
				return errors.New("choose an existing directory for the pool file")
			}
		}
		if assets != "" || pack != "" {
			pool.LinuxSHA256, err = w.exportLinux(ctx, layout, c, assets, pack)
			if err != nil || export == "" {
				return err
			}
		}
		data, err := pool.Encode()
		if err != nil {
			return err
		}
		if err = publishNew(export, data); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(out, "Pool settings exported without credentials. Share this file only with trusted hosts.")
		return nil
	}
	var pool setup.Pool
	var requested *setup.Pool
	if poolPath != "" {
		var err error
		pool, err = readPool(poolPath)
		if err != nil {
			return err
		}
		if err := describePool(out, pool); err != nil {
			return err
		}
		requested = &pool
	}
	layout, err := paths.Resolve()
	if err != nil {
		return err
	}
	var saved *config.Config
	if w.on("plan") {
		saved, err = config.Load(layout.Config)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.New("cannot read existing configuration. Run bivouac config validate")
		}
	} else {
		if windows.GetCurrentProcessToken().IsElevated() {
			return errors.New("run setup from a normal terminal. It requests administrator approval only for system changes")
		}
		saved, err = resumeSetup(layout, requested)
		if err != nil {
			return err
		}
		if saved == nil {
			if err = freshHome(layout); err != nil {
				return err
			}
		}
	}
	if w.on("plan") && saved != nil && requested != nil {
		if err := comparePool(out, saved, pool); err != nil {
			return err
		}
	}
	guests, err := w.guests(saved)
	if err != nil {
		return err
	}
	sandbox := guests.Windows == "sandbox"
	if bundledVMHostSHA256 != "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if err = verifyBundle(filepath.Dir(exe), guests); err != nil {
			return err
		}
	}
	if saved == nil && poolPath != "" {
		if err := w.usePool(guests, poolPath, pool); err != nil {
			return err
		}
	}
	if !w.on("plan") && !w.on("check-sandbox") {
		if err := w.validate(guests, saved != nil); err != nil {
			return err
		}
	}
	if !w.on("plan") {
		if err := ensureSetupHome(layout); err != nil {
			return err
		}
	}
	host := hostinfo.Get()
	if w.on("check-linux") {
		if _, err := setup.Size(host); err != nil {
			return err
		}
		checks := guests.Preflight()
		if err := setup.ManualPrerequisite(checks); err != nil {
			return err
		}
		if showChecks(out, checks) {
			return errors.New("resolve host prerequisites before Linux validation. Run bivouac setup for guided repair")
		}
		_, err := w.prepareLinux(ctx, layout, saved, nil)
		return err
	}
	if w.on("check-sandbox") {
		if !sandbox {
			return errors.New("this home is configured for HCS")
		}
		size, err := setup.Size(host)
		if err != nil {
			return err
		}
		checks := guestPreflight(ctx, guests)
		if err := setup.ManualPrerequisite(checks); err != nil {
			return err
		}
		if showChecks(out, checks) {
			return errors.New("resolve host prerequisites before Sandbox validation. Run bivouac setup for guided repair")
		}
		win, err := w.sandboxRunner(ctx, layout, saved)
		if err != nil {
			return err
		}
		return w.probeSandbox(ctx, layout, win, size.MemoryGB)
	}
	if w.on("plan") {
		_, _ = fmt.Fprintln(out, "Bivouac       ", version())
		if saved != nil {
			_, _ = fmt.Fprintf(out, "Saved settings %d job slot(s), auto-pause %t. Sizing below shows setup defaults.\n", saved.Budget.MaxInstances, saved.Presence.Enabled)
		}
	}
	sizeErr := previewSetup(host, out, guests)
	inspect := func() []setup.Check { return guestPreflight(ctx, guests) }
	checks := inspect()
	if err := setup.ManualPrerequisite(checks); err != nil {
		return err
	}
	blocked := showChecks(out, checks)
	if sizeErr != nil {
		return sizeErr
	}
	if w.on("plan") {
		if guests.Linux {
			reportLinuxMemory(out)
			switch {
			case saved != nil:
				_, _ = fmt.Fprintln(out, "Linux setup    Uses the saved guest configuration.")
			case linuxZIP(w.flags["linux"]):
				_, _ = fmt.Fprintln(out, "Linux setup    Bring the matching guest SSH key for the prepared ZIP.")
			case bundledCrosvmSHA256 == "":
				_, _ = fmt.Fprintln(out, "Stock Ubuntu   This build omits Crosvm and qemu-img. Extract the Windows release ZIP or supply a verified runtime or prepared Linux bundle.")
			default:
				exe, err := os.Executable()
				if err != nil {
					return err
				}
				if err = setup.VerifyRuntime(ctx, filepath.Join(filepath.Dir(exe), setup.RuntimeFolder, bundledCrosvmSHA256), bundledCrosvmSHA256); err != nil {
					return err
				}
				_, _ = fmt.Fprintln(out, "Stock Ubuntu   Verified bundled Crosvm, gfxstream, qemu-img and adjacent DLLs.")
			}
		}
		if guests.Windows == "hcs" {
			if err := hcsPlan(ctx, out, w.flags["hcs-image-dir"]); err != nil {
				return err
			}
		}
		_, _ = fmt.Fprintln(out, "No changes made. Guest boots and GitHub access were not tested.")
		if blocked {
			return errors.New("resolve the marked prerequisites or run bivouac setup for guided repair")
		}
		return nil
	}
	if saved == nil && poolPath == "" {
		_, _ = fmt.Fprintln(out, "To share routing settings across Windows and macOS hosts, run bivouac setup --export-pool pool.toml on an existing host, or enter \"new\" to create a pool now.")
		defaultChoice := "pool.toml"
		if _, err := os.Stat(defaultChoice); errors.Is(err, os.ErrNotExist) {
			defaultChoice = "new"
		}
		choice, err := w.ask("Trusted pool file or \"new\"", defaultChoice)
		if err != nil {
			return err
		}
		if strings.EqualFold(choice, "new") {
			pool, err = w.promptNewPool(guests.Windows != "", guests.Linux, false, false)
			if err != nil {
				return err
			}
			if err := describePool(out, pool); err != nil {
				return err
			}
		} else {
			pool, err = readPool(choice)
			if err != nil {
				return err
			}
			if err := describePool(out, pool); err != nil {
				return err
			}
			if err := w.usePool(guests, choice, pool); err != nil {
				return err
			}
		}
	}
	if sandbox {
		if saved != nil && requested == nil {
			if _, err := fmt.Fprintf(out, "Saved pool     %s (group %q)\n", saved.GitHub.URL, saved.GitHub.RunnerGroup); err != nil {
				return err
			}
		}
		if err := w.trustSandbox(); err != nil {
			return err
		}
	}
	if blocked {
		if w.on("non-interactive") {
			return errors.New("prerequisites missing. Run interactive setup for administrator-approved repairs, then retry")
		}
		if err = w.repair(ctx, guests, checks, inspect); err != nil {
			return err
		}
	}
	sizing, err := setup.Size(host)
	if err != nil {
		return err
	}
	var win config.Provider
	if guests.Windows == "hcs" {
		info, err := w.ensureHost(ctx)
		if err != nil {
			return err
		}
		if saved == nil {
			h, err := w.windowsImage(info, sizing)
			if err != nil {
				return err
			}
			win.HCS = &h
		}
	}
	if sandbox {
		win.WinSandbox, err = w.sandboxRunner(ctx, layout, saved)
		if err != nil {
			return err
		}
		if saved == nil {
			if err := w.probeSandbox(ctx, layout, win.WinSandbox, sizing.MemoryGB); err != nil {
				return err
			}
		}
	}
	opts := setup.WindowsOptions{Windows: win}
	if guests.Linux {
		linux, err := w.prepareLinux(ctx, layout, saved, nil)
		if err != nil {
			return err
		}
		opts.Linux = &linux
	}
	if saved != nil {
		_, _ = fmt.Fprintln(out, "Resuming the saved configuration. CI is off.")
		return w.verifyAndEnroll(ctx, layout, saved)
	}
	opts.AutoPause, err = w.confirm("auto-pause", "Pause new jobs while using this PC? Active jobs finish. Resume after 10 minutes idle or 30 seconds locked.", false)
	if err != nil {
		return err
	}
	id := newID() + newID()
	data, err := sizing.Config(pool, id, opts)
	if err != nil {
		return err
	}
	if err = w.finish(ctx, layout, data, secret.Default()); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out, "Local settings saved. CI is off.")
	c, err := config.Parse(data)
	if err != nil {
		return err
	}
	if a, ok := sandboxBootstrap(win.WinSandbox); ok {
		if store := (env{layout: layout}).runnerStores(c)["windows"]; store != nil {
			if err := store.Seed(a); err != nil {
				_, _ = fmt.Fprintln(out, "Could not reuse the tested runner ZIP. The manager will download and validate it again.")
			}
		}
	}
	return w.verifyAndEnroll(ctx, layout, c)
}

func comparePool(out io.Writer, c *config.Config, pool setup.Pool) error {
	current, err := setup.PoolFromConfig(c)
	if err != nil {
		return err
	}
	if !resumePoolMatches(current, pool) {
		return errors.New("saved GitHub settings or routing labels differ from the supplied pool. Check the pool file and BIVOUAC_HOME")
	}
	_, _ = fmt.Fprintln(out, "Pool           Saved GitHub settings and labels match for the configured runners.")
	return nil
}

func (w *wizard) usePool(guests setup.WindowsGuests, path string, pool setup.Pool) error {
	if guests.Windows != "" && len(pool.WindowsLabels) == 0 {
		return errors.New("pool has no windows_labels. Choose --runners linux or use a pool with Windows labels")
	}
	if guests.Linux {
		if len(pool.LinuxLabels) == 0 {
			return errors.New("pool has no linux_labels. Choose --runners windows or use a pool with Linux x64 labels")
		}
		return w.poolLinux(path, pool)
	}
	return nil
}

func previewSetup(host hostinfo.Info, out io.Writer, guests setup.WindowsGuests) error {
	s, err := setup.Size(host)
	if err != nil {
		return err
	}
	var lines strings.Builder
	switch guests.Windows {
	case "sandbox":
		fmt.Fprintf(&lines, "Windows Sandbox %d GiB RAM, trusted jobs only, shared cache disabled\n", s.MemoryGB)
	case "hcs":
		fmt.Fprintf(&lines, "Windows (HCS)  %d vCPUs, %d GiB RAM\n", s.CPU, s.MemoryGB)
	}
	if guests.Linux {
		fmt.Fprintf(&lines, "Linux (Crosvm) %d vCPUs, %d GiB RAM\n", s.CPU, s.MemoryGB)
	}
	_, err = fmt.Fprintf(out, "Windows setup • one job at a time\n"+
		"Host           %d logical CPUs, %d GiB usable RAM\n"+
		"Host reserve   %d logical CPUs, %d GiB RAM\n"+
		"%sScale sets     %d shared guest slot, no idle pool\n\n",
		host.CPUs, host.MemoryBytes>>30, s.Budget.ReserveCPU, s.Budget.ReserveMemoryGB, lines.String(), s.Budget.MaxInstances)
	return err
}

func (w wizard) windowsImage(info vmhost.Info, s setup.Sizing) (config.HCS, error) {
	var h config.HCS
	names, err := compatibleImages(info, s)
	if err != nil {
		return h, err
	}
	name := names[0]
	if len(names) > 1 || w.flags["windows-image"] != "" {
		name, err = w.value("windows-image", "Windows image ("+strings.Join(names, ", ")+")", "")
		if err != nil {
			return h, err
		}
		if !slices.Contains(names, name) {
			return h, fmt.Errorf("choose --windows-image from %s", strings.Join(names, ", "))
		}
	}
	guest := info.ImageGuests[name]
	_, _ = fmt.Fprintf(w.out, "Windows image  %s\n", name)
	return config.HCS{Image: name, GuestName: guest.Name, GuestUser: guest.User, RunnerDir: "C:\\actions-runner"}, nil
}

const portableLinuxFile = "bivouac-linux.json"

func (w wizard) exportLinux(ctx context.Context, l paths.Layout, c *config.Config, dir, pack string) (string, error) {
	out := w.out
	var linux *config.Crosvm
	for _, p := range c.Providers {
		if p.Crosvm == nil {
			continue
		}
		if linux != nil {
			return "", errors.New("choose a source home with only one Crosvm provider")
		}
		linux = p.Crosvm
	}
	if linux == nil {
		return "", errors.New("no configured Crosvm provider")
	}
	if err := resolveRuntime(ctx, l.BaselineInputs, linux, bundledCrosvmSHA256); err != nil {
		return "", err
	}
	if linux.SSHKey == "" {
		key, err := linuxGuestKey("")
		if err != nil {
			return "", err
		}
		copyConfig := *linux
		copyConfig.SSHKey = key
		linux = &copyConfig
	}
	if pack != "" {
		if !strings.EqualFold(filepath.Ext(pack), ".zip") {
			return "", errors.New("choose a .zip file for --pack-linux")
		}
		dest, err := filepath.Abs(pack)
		if err != nil {
			return "", err
		}
		if _, err := os.Lstat(dest); !errors.Is(err, os.ErrNotExist) {
			return "", errors.New("choose a new Linux ZIP destination")
		}
		if w.on("prepare-linux") {
			prepared, err := w.prepareExport(ctx, l, *linux)
			if err != nil {
				return "", err
			}
			linux = &prepared
		} else if err := setup.CheckLinux(*linux); err != nil {
			return "", fmt.Errorf("%w. For a credential-free generic source, add --prepare-linux with CI off and the manager stopped", err)
		}
		_, _ = fmt.Fprintln(out, "Packing the Linux image and runtime. Large disks can take several minutes.")
		pin, err := setup.PackLinux(ctx, *linux, dest)
		if err != nil {
			return "", err
		}
		_, err = fmt.Fprintf(out, "Private Linux ZIP created. Transfer the dedicated SSH key separately. Verify this SHA-256 on each PC.\n%s\n", pin)
		return pin, err
	}
	if err := setup.CheckLinux(*linux); err != nil {
		return "", err
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	_, _ = fmt.Fprintln(out, "Hashing the prepared Linux disk and runtime. This may take several minutes.")
	data, err := setup.ExportLinux(*linux, root)
	if err != nil {
		return "", err
	}
	if err = publishNew(filepath.Join(root, portableLinuxFile), data); err != nil {
		return "", err
	}
	_, _ = fmt.Fprintln(out, "Created bivouac-linux.json. Transfer only the listed files and trusted manifest. Keep SSH keys and controller state separate.")
	return "", nil
}
