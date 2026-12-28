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
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/github"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/secret"
	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/GomerPiles/bivouac/internal/vmhost"
	"golang.org/x/sys/windows"
)

const setupHelp = `  setup [--pool FILE] configure Windows Sandbox and Linux on Windows x64
  setup --help        show all setup choices and a non-interactive example
  setup --windows hcs use a prepared Windows image instead of Sandbox
  setup --plan        check Windows prerequisites without making changes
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
	export, assets, poolPath := w.flags["export-pool"], w.flags["export-linux"], w.flags["pool"]
	pack := w.flags["pack-linux"]
	if export != "" || assets != "" || pack != "" {
		layout, err := paths.Resolve()
		if err != nil {
			return err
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
	if bundledVMHostSHA256 != "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if err = verifyBundle(filepath.Dir(exe)); err != nil {
			return err
		}
		_, _ = fmt.Fprintln(out, "Verified the packaged VM host and Linux helper.")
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
		saved, _ = config.Load(layout.Config)
		if saved != nil {
			if _, ok := saved.Providers["windows"]; !ok {
				saved = nil
			}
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
	backend := w.flags["windows"]
	if saved == nil {
		backend, err = w.backend()
		if err != nil {
			return err
		}
	}
	sandbox, err := sandboxSelected(backend, saved)
	if err != nil {
		return err
	}
	if !w.on("plan") && !w.on("check-sandbox") {
		if saved == nil && poolPath != "" {
			if err := w.poolLinux(poolPath, pool); err != nil {
				return err
			}
		}
		if err := w.validate(sandbox, saved != nil); err != nil {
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
		checks := setup.Preflight()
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
		checks := sandboxPreflight(ctx)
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
	sizeErr := previewSetup(host, out, sandbox)
	inspect := setup.Preflight
	if sandbox {
		inspect = func() []setup.Check { return sandboxPreflight(ctx) }
	}
	checks := inspect()
	if err := setup.ManualPrerequisite(checks); err != nil {
		return err
	}
	blocked := showChecks(out, checks)
	if sizeErr != nil {
		return sizeErr
	}
	if w.on("plan") {
		reportLinuxMemory(out)
		if bundledCrosvmSHA256 == "" {
			_, _ = fmt.Fprintln(out, "Stock Ubuntu   This build omits Crosvm and qemu-img. Use a runtime-inclusive package, trusted --linux-runtime with --runtime-sha256, or a prepared Linux bundle.")
		} else {
			_, _ = fmt.Fprintln(out, "Stock Ubuntu   Includes Crosvm and qemu-img. Setup verifies the tools before preparing the image.")
		}
		if !sandbox {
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
		_, _ = fmt.Fprintln(out, "To share routing settings, run bivouac setup --export-pool pool.toml on a pool member. Transfer only the trusted profile. A stock Linux install needs no disk from that host.")
		path, err := w.ask("Trusted pool file", "pool.toml")
		if err != nil {
			return err
		}
		pool, err = readPool(path)
		if err != nil {
			return err
		}
		if err := describePool(out, pool); err != nil {
			return err
		}
		if err := w.poolLinux(path, pool); err != nil {
			return err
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
		if err = w.repair(ctx, checks, elevateSetup, inspect); err != nil {
			return err
		}
	}
	sizing, err := setup.Size(host)
	if err != nil {
		return err
	}
	var win config.Provider
	if !sandbox {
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
	linux, err := w.prepareLinux(ctx, layout, saved, nil)
	if err != nil {
		return err
	}
	if saved != nil {
		_, _ = fmt.Fprintln(out, "Resuming the saved configuration. CI is off.")
		return w.verifyAndEnroll(ctx, layout, saved)
	}
	id := newID() + newID()
	data, err := sizing.Config(pool, id, win, linux)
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

func (w wizard) verifyAndEnroll(ctx context.Context, layout paths.Layout, c *config.Config) error {
	e := env{layout: layout, files: control.Files{Dir: layout.State}}
	if err := e.doctorTo(ctx, nil, w.out); err != nil {
		return fmt.Errorf("%w. Fix local checks before running bivouac doctor --github", err)
	}
	enrolled, err := w.enroll(ctx, c, func() (github.ScaleSets, error) {
		gh, _, err := e.githubClients(ctx, c)
		return gh, err
	})
	if err != nil || !enrolled {
		return err
	}
	return w.startup(ctx, e.install, func(ctx context.Context) error {
		return e.setMode(ctx, control.ModeOn, []string{"--wait"})
	})
}

func (w wizard) startup(ctx context.Context, install, start func(context.Context) error) error {
	_, _ = fmt.Fprintln(w.out, "Run bivouac start or bivouac restart later. Use bivouac shutdown to finish jobs and stop Bivouac only. Add --force to cancel jobs.")
	installLogin, err := w.confirm("start-at-login", "Start the manager at sign-in? Choose yes for a dedicated PC, no for manual runs.", false)
	if err != nil {
		return err
	}
	if !installLogin {
		_, _ = fmt.Fprintln(w.out, "CI stays off. Run bivouac start for a background manager, or bivouac install to enable sign-in startup later.")
		return nil
	}
	if err := install(ctx); err != nil {
		return err
	}
	accept, err := w.confirm("accept-jobs", "Accept jobs now and at future sign-ins? Choose no to review routing first.", false)
	if err != nil {
		return err
	}
	if !accept {
		_, _ = fmt.Fprintln(w.out, "CI stays off. Run bivouac start when ready.")
		return nil
	}
	return start(ctx)
}

func (w wizard) enroll(ctx context.Context, c *config.Config, connect func() (github.ScaleSets, error)) (bool, error) {
	enroll, err := w.confirm("enroll", fmt.Sprintf("Join %s in group %q? This creates or verifies both scale sets. CI stays off until enabled.", c.GitHub.URL, c.GitHub.RunnerGroup), false)
	if err != nil {
		return false, err
	}
	if !enroll {
		_, _ = fmt.Fprintln(w.out, "Saved locally. Run bivouac setup again to enroll.")
		return false, nil
	}
	gh, err := connect()
	if err != nil {
		return false, errors.New("could not authenticate with GitHub. Check the App settings and retry with bivouac setup")
	}
	for _, name := range c.ProviderNames() {
		p := c.Providers[name]
		labels := p.ScaleSetLabelNames()
		got, err := gh.Ensure(ctx, p.ScaleSet, c.GitHub.RunnerGroup, labels)
		if err != nil {
			return false, fmt.Errorf("could not verify the %s scale set. Retry with bivouac setup", name)
		}
		if missing, extra := github.LabelDiff(labels, got.Labels); len(missing)+len(extra) != 0 {
			return false, fmt.Errorf("%s routing labels differ on GitHub. Inspect with bivouac doctor --github before activation", name)
		}
	}
	_, _ = fmt.Fprintln(w.out, "Both scale sets verified.")
	return true, nil
}

func previewSetup(host hostinfo.Info, out io.Writer, sandbox bool) error {
	s, err := setup.Size(host)
	if err != nil {
		return err
	}
	win := fmt.Sprintf("Windows (HCS)  %d vCPUs, %d GiB RAM", s.CPU, s.MemoryGB)
	if sandbox {
		win = fmt.Sprintf("Windows Sandbox %d GiB RAM, trusted jobs only, shared cache disabled", s.MemoryGB)
	}
	_, err = fmt.Fprintf(out, "Windows setup • one job at a time\n"+
		"Host           %d logical CPUs, %d GiB usable RAM\n"+
		"Host reserve   %d logical CPUs, %d GiB RAM\n"+
		"%s\n"+
		"Linux (Crosvm) %d vCPUs, %d GiB RAM\n"+
		"Scale sets     %d shared guest slot, no idle pool\n\n",
		host.CPUs, host.MemoryBytes>>30, s.Budget.ReserveCPU, s.Budget.ReserveMemoryGB, win, s.CPU, s.MemoryGB, s.Budget.MaxInstances)
	return err
}

func (w wizard) ask(prompt, fallback string) (string, error) {
	if fallback != "" {
		prompt += " [" + fallback + "]"
	}
	if _, err := fmt.Fprint(w.out, prompt, "> "); err != nil {
		return "", err
	}
	if w.in == nil || !w.in.Scan() {
		return "", errors.New("setup cancelled before saving")
	}
	v := strings.TrimSpace(w.in.Text())
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		v = v[1 : len(v)-1]
	}
	if v == "" {
		v = fallback
	}
	if v == "" {
		return "", errors.New("setup cancelled before saving")
	}
	return v, nil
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

func readPool(path string) (setup.Pool, error) {
	data, err := readSetupFile(path, 256<<10)
	if err != nil {
		return setup.Pool{}, errors.New("cannot read pool file")
	}
	return setup.DecodePool(data)
}

func describePool(out io.Writer, p setup.Pool) error {
	_, err := fmt.Fprintf(out, "GitHub         %s\nRunner group   %s\nRouting        %d Windows labels, %d Linux labels\n", p.URL, p.RunnerGroup, len(p.WindowsLabels), len(p.LinuxLabels))
	return err
}
