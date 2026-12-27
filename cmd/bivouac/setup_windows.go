//go:build windows && amd64

package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/github"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/provider/hcsvm"
	"github.com/GomerPiles/bivouac/internal/secret"
	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/GomerPiles/bivouac/internal/vmhost"
	"golang.org/x/sys/windows"
)

func setupCmd(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	if len(args) > 0 && (args[0] == repairWindows || args[0] == repairSandbox || args[0] == installHost) {
		return setupAdmin(ctx, args)
	}
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(out)
	plan := fs.Bool("plan", false, "check host prerequisites without making changes")
	probe := fs.Bool("check-sandbox", false, "test an offline Sandbox without Linux assets or pool credentials")
	backend := fs.String("windows", "", "Windows backend for a new host (sandbox by default, or hcs)")
	export := fs.String("export-pool", "", "export shared settings to a new file")
	assets := fs.String("export-linux", "", "write a portable manifest in a prepared Linux asset directory")
	poolPath := fs.String("pool", "", "trusted pool settings from another host")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		return nil
	} else if err != nil || fs.NArg() != 0 || ((*probe || *export != "" || *assets != "") && fs.NFlag() != 1) {
		return errUsage
	}
	if *export != "" || *assets != "" {
		layout, err := paths.Resolve()
		if err != nil {
			return err
		}
		c, err := config.Load(layout.Config)
		if err != nil {
			return errors.New("cannot load the source config. Check BIVOUAC_HOME and run bivouac config validate")
		}
		if *assets != "" {
			return exportLinux(c, *assets, out)
		}
		pool, err := setup.PoolFromConfig(c)
		if err != nil {
			return err
		}
		data, err := pool.Encode()
		if err != nil {
			return err
		}
		if err = publishNew(*export, data); err != nil {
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
	if *poolPath != "" {
		var err error
		pool, err = readPool(*poolPath)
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
	if *plan {
		saved, _ = config.Load(layout.Config)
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
	sandbox, err := sandboxSelected(*backend, saved)
	if err != nil {
		return err
	}
	host := hostinfo.Get()
	if *probe {
		if !sandbox {
			return errors.New("this home is configured for HCS")
		}
		size, err := setup.Size(host)
		if err != nil {
			return err
		}
		w := wizard{bufio.NewScanner(in), out}
		if !sandboxAvailable(ctx) {
			return errors.New("cannot access Windows Sandbox CLI. Run setup for guided repair or check the wsb.exe app alias")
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
	blocked := showChecks(out, checks)
	if sizeErr != nil {
		return sizeErr
	}
	if *plan {
		_, _ = fmt.Fprintln(out, "No changes made. Guest images and GitHub access were not checked.")
		if blocked {
			return errors.New("resolve the marked prerequisites or run bivouac setup for guided repair")
		}
		return nil
	}
	w := wizard{bufio.NewScanner(in), out}
	if saved == nil && *poolPath == "" {
		_, _ = fmt.Fprintln(out, "On a configured host, run bivouac setup --export-pool pool.toml and bring that file here.")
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
		if err = w.repair(ctx, checks, elevateSetup, inspect); err != nil {
			return err
		}
	}
	sizing, err := setup.Size(host)
	if err != nil {
		return err
	}
	var win config.Provider
	if sandbox {
		win.WinSandbox, err = w.sandboxRunner(ctx, layout, saved)
		if err != nil {
			return err
		}
	} else {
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
	if saved != nil {
		_, _ = fmt.Fprintln(out, "Resuming the saved configuration. CI is off.")
		if err = setup.CheckLinux(*saved.Providers["linux"].Crosvm); err != nil {
			return err
		}
		return w.verifyAndEnroll(ctx, layout, saved)
	}
	linux, err := w.linuxImage(layout)
	if err != nil {
		return err
	}
	if err = setup.CheckLinux(linux); err != nil {
		return err
	}
	if sandbox {
		if err := w.probeSandbox(ctx, layout, win.WinSandbox, sizing.MemoryGB); err != nil {
			return err
		}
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
	return w.verifyAndEnroll(ctx, layout, c)
}

func (w wizard) verifyAndEnroll(ctx context.Context, layout paths.Layout, c *config.Config) error {
	e := env{layout: layout, files: control.Files{Dir: layout.State}}
	if err := e.doctor(ctx, nil); err != nil {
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
	if _, err := fmt.Fprint(w.out, "Start the manager at login from this folder? [y/N]> "); err != nil {
		return err
	}
	if !w.in.Scan() || !affirmative(w.in.Text()) {
		_, _ = fmt.Fprintln(w.out, "CI stays off. For foreground use, run bivouac on and then bivouac run.")
		return nil
	}
	if err := install(ctx); err != nil {
		return err
	}
	if _, err := fmt.Fprint(w.out, "Accept jobs now and after login? [y/N]> "); err != nil {
		return err
	}
	if !w.in.Scan() || !affirmative(w.in.Text()) {
		_, _ = fmt.Fprintln(w.out, "CI stays off. Run bivouac on when ready.")
		return nil
	}
	return start(ctx)
}

func (w wizard) enroll(ctx context.Context, c *config.Config, connect func() (github.ScaleSets, error)) (bool, error) {
	if _, err := fmt.Fprintf(w.out, "Create and verify two scale sets in %s for group %q? [y/N]> ", c.GitHub.URL, c.GitHub.RunnerGroup); err != nil {
		return false, err
	}
	if !w.in.Scan() || !affirmative(w.in.Text()) {
		_, _ = fmt.Fprintln(w.out, "Skipped enrollment. Run bivouac doctor --github when ready.")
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

func affirmative(answer string) bool {
	answer = strings.TrimSpace(answer)
	return strings.EqualFold(answer, "y") || strings.EqualFold(answer, "yes")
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

type wizard struct {
	in  *bufio.Scanner
	out io.Writer
}

func (w wizard) ask(prompt, fallback string) (string, error) {
	if fallback != "" {
		prompt += " [" + fallback + "]"
	}
	if _, err := fmt.Fprint(w.out, prompt, "> "); err != nil {
		return "", err
	}
	if !w.in.Scan() {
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
	if len(info.Images) == 0 {
		return h, errors.New("no Windows images on VM host")
	}
	name := info.Images[0]
	if len(info.Images) > 1 {
		var err error
		name, err = w.ask("Windows image ("+strings.Join(info.Images, ", ")+")", "")
		if err != nil {
			return h, err
		}
	}
	if err := hcsvm.CheckInfo(info, name, uint32(s.CPU), uint64(s.MemoryGB)*1024); err != nil { // #nosec G115 -- Size bounds CPU and memory.
		return h, err
	}
	guest := info.ImageGuests[name]
	if guest.Name == "" || guest.User == "" {
		return h, errors.New("missing prepared guest identity. Check the VM host build and image manifest")
	}
	_, _ = fmt.Fprintf(w.out, "Windows image  %s\n", name)
	return config.HCS{Image: name, GuestName: guest.Name, GuestUser: guest.User, RunnerDir: "C:\\actions-runner"}, nil
}

const portableLinuxFile = "bivouac-linux.json"

func exportLinux(c *config.Config, dir string, out io.Writer) error {
	var linux *config.Crosvm
	for _, p := range c.Providers {
		if p.Crosvm == nil {
			continue
		}
		if linux != nil {
			return errors.New("choose a source home with only one Crosvm provider")
		}
		linux = p.Crosvm
	}
	if linux == nil {
		return errors.New("no configured Crosvm provider")
	}
	if err := setup.CheckLinux(*linux); err != nil {
		return err
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out, "Hashing the prepared Linux disk and runtime. This may take several minutes.")
	data, err := setup.ExportLinux(*linux, root)
	if err != nil {
		return err
	}
	if err = publishNew(filepath.Join(root, portableLinuxFile), data); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out, "Created bivouac-linux.json. Transfer only the listed files and trusted manifest. Keep SSH keys and controller state separate.")
	return nil
}

func (w wizard) linuxImage(layout paths.Layout) (config.Crosvm, error) {
	var l config.Crosvm
	fallback := "prepared-options.json"
	if _, err := os.Stat(portableLinuxFile); err == nil {
		fallback = portableLinuxFile
	}
	path, err := w.ask("Trusted bivouac-linux.json or prepared Crosvm options", fallback)
	if err != nil {
		return l, err
	}
	if strings.EqualFold(filepath.Base(path), portableLinuxFile) {
		path, err = filepath.Abs(path)
		if err != nil {
			return l, err
		}
		data, err := readSetupFile(path, 256<<10)
		if err != nil {
			return l, err
		}
		_, _ = fmt.Fprintln(w.out, "Verifying the Linux disk and runtime. This may take several minutes.")
		l, err = setup.ImportLinux(data, filepath.Dir(path))
		if err != nil {
			return l, err
		}
		l.Root = filepath.Join(layout.VMs, "linux")
		l.SSHKey, err = w.ask("Absolute path to the guest SSH key file", "")
		return l, err
	}
	o, err := readCrosvmOptions(path)
	if err != nil {
		return l, err
	}
	// Never adopt the source machine's controller or disposable instance root.
	l = config.Crosvm{Root: filepath.Join(layout.VMs, "linux"), Binary: o.Binary, BinarySHA256: o.BinarySHA256, QemuImg: o.QemuImg, BaselineName: o.BaselineName, Baseline: o.Baseline, Kernel: o.Kernel, KernelSHA256: o.KernelSHA256, Initrd: o.Initrd, InitrdSHA256: o.InitrdSHA256}
	var helper string
	if bundledLinuxHelperSHA256 != "" {
		exe, err := os.Executable()
		if err != nil {
			return l, err
		}
		helper = filepath.Join(filepath.Dir(exe), "bivouac-linux-amd64")
	}
	if l.Helper, err = w.ask("Absolute path to the Linux guest helper", helper); err != nil {
		return l, err
	}
	if l.SSHKey, err = w.ask("Absolute path to the guest SSH key file", ""); err != nil {
		return l, err
	}
	l.User, err = w.ask("Linux guest account", "ciuser")
	return l, err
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
