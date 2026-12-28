//go:build darwin && arm64

package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/guestagent"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/linuxguest"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/provider/vz"
	"github.com/GomerPiles/bivouac/internal/runner"
	"github.com/GomerPiles/bivouac/internal/secret"
	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/GomerPiles/bivouac/internal/state"
	"github.com/GomerPiles/bivouac/internal/vm"
	"github.com/GomerPiles/bivouac/internal/vzbuild"
	"github.com/GomerPiles/bivouac/internal/vzrecipe"
)

const setupHelp = `  setup [--pool FILE] configure macOS and Linux ARM64 runners on Apple Silicon
  setup --help        show all setup choices and an unattended example
  setup --plan        check Apple Silicon prerequisites and sizing without changes
  setup --check-macos test an offline macOS baseline clone without joining a pool
  setup --check-linux build and test Linux ARM64 without joining a pool
  setup --export-pool FILE  save shared pool settings without credentials
`

func parseMacOSWizard(args []string, in io.Reader, out io.Writer) (wizard, error) {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	help := func() {
		fs.SetOutput(out)
		_, _ = fmt.Fprint(out, `bivouac setup [options]

Press Enter for the value in brackets. Supply flags to skip individual questions.
For unattended Linux ARM64 setup using a shared pool file, run

  bivouac setup --non-interactive --runners linux --pool pool.toml --app-key-file FILE --save

For macOS + Linux ARM64 with an imported or local Tart macOS VM, add

  --runners both --macos-source ~/.tart/vms/<vm> --macos-baseline ci-macos

Use --enroll to create or verify GitHub scale sets, then add --start-at-login
and --accept-jobs to run unattended after sign-in. Never paste key material.

`)
		fs.PrintDefaults()
	}
	fs.Bool("plan", false, "preview sizing, prerequisites and discovered VMs without making changes")
	fs.String("export-pool", "", "export shared pool settings to a new file without credentials")
	fs.Bool("check-macos", false, "test an offline macOS baseline clone without joining a pool")
	fs.Bool("check-linux", false, "build (if needed) and test a Linux ARM64 baseline without joining a pool")
	fs.Bool("non-interactive", false, "never prompt; fail if required inputs are missing")
	fs.String("runners", "", "runner OS targets to configure: both, linux, or macos")
	fs.String("pool", "", "trusted pool.toml from an existing Windows or macOS pool member")
	fs.String("macos-labels", "", "comma-separated GitHub routing labels for macOS (overrides/adds to pool)")
	fs.String("linux-labels", "", "comma-separated GitHub routing labels for Linux ARM64 (overrides/adds to pool)")
	fs.String("macos-baseline", "", "stored macOS baseline name (or target name when importing --macos-source)")
	fs.String("macos-source", "", "local Tart-format macOS VM directory to import copy-on-write")
	fs.String("macos-runner-dir", "", "runner directory inside the macOS baseline (default /Users/admin/actions-runner)")
	fs.Bool("prepare-macos", false, "run CI background-service tuning (image build) on a newly imported macOS baseline")
	fs.String("linux-baseline", "", "Linux ARM64 baseline name (default "+vzrecipe.DefaultName+")")
	fs.String("linux-helper", "", "static linux/arm64 bivouac helper binary (default packaged helper beside bivouac)")
	fs.Int("linux-disk-gb", 0, "sparse disk size in GiB for a new Linux ARM64 baseline (0 = auto from free disk)")
	fs.Int("foreign-slots", -1, "Apple macOS VM slots reserved for another manager such as Tartelet (-1 = auto)")
	fs.Int("max-instances", 0, "maximum concurrent guests across configured providers (0 = auto)")
	fs.Int("cpu", 0, "vCPUs per guest override (0 = auto)")
	fs.Int("memory-gb", 0, "GiB RAM per guest override (0 = auto)")
	fs.String("app-key-file", "", "GitHub App PEM file to import into macOS Keychain")
	fs.Bool("save", false, "save a new local configuration and App credential with CI off")
	fs.Bool("enroll", false, "create or verify GitHub scale sets")
	fs.Bool("start-at-login", false, "install the macOS LaunchAgent after --enroll")
	fs.Bool("accept-jobs", false, "start accepting jobs now and at future sign-ins after --start-at-login")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			help()
			return wizard{}, err
		}
		return wizard{}, errors.New("invalid setup option or value. See bivouac setup --help")
	}
	w := wizard{out: out, flags: make(map[string]string)}
	fs.Visit(func(f *flag.Flag) { w.flags[f.Name] = f.Value.String() })
	if fs.NArg() != 0 {
		return wizard{}, errUsage
	}
	for name, value := range w.flags {
		if strings.TrimSpace(value) == "" {
			return wizard{}, fmt.Errorf("--%s needs a value", name)
		}
		if name == "export-pool" && len(w.flags) > 1 {
			return wizard{}, errUsage
		}
		if w.on("plan") && !slices.Contains([]string{"plan", "runners", "pool", "foreign-slots", "max-instances", "cpu", "memory-gb", "linux-disk-gb", "linux-helper", "non-interactive"}, name) {
			return wizard{}, errUsage
		}
		if w.on("check-macos") && !slices.Contains([]string{"check-macos", "macos-baseline", "macos-source", "macos-runner-dir", "foreign-slots", "cpu", "memory-gb", "non-interactive"}, name) {
			return wizard{}, errUsage
		}
		if w.on("check-linux") && !slices.Contains([]string{"check-linux", "linux-baseline", "linux-helper", "linux-disk-gb", "cpu", "memory-gb", "non-interactive"}, name) {
			return wizard{}, errUsage
		}
	}
	if r := strings.ToLower(w.flags["runners"]); r != "" && r != "both" && r != "linux" && r != "macos" {
		return wizard{}, errors.New("--runners must be both, linux, or macos")
	}
	if w.on("accept-jobs") && !w.on("start-at-login") {
		return wizard{}, errors.New("--accept-jobs requires --start-at-login and --enroll")
	}
	if w.on("start-at-login") && !w.on("enroll") {
		return wizard{}, errors.New("--start-at-login requires --enroll")
	}
	if !w.on("non-interactive") && in != nil {
		w.in = bufio.NewScanner(in)
	}
	return w, nil
}

func setupCmd(ctx context.Context, args []string, in io.Reader, out io.Writer) error {
	w, err := parseMacOSWizard(args, in, out)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	if err != nil {
		return err
	}
	layout, err := paths.Resolve()
	if err != nil {
		return err
	}
	if export := w.flags["export-pool"]; export != "" {
		return exportPoolFile(layout, export, out)
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	bundledHelper, err := verifyMacOSBundle(filepath.Dir(exe))
	if err != nil {
		return err
	}
	if bundledHelper != "" {
		_, _ = fmt.Fprintln(out, "Verified the packaged Linux ARM64 guest helper.")
	}

	var pool setup.Pool
	var requested *setup.Pool
	poolPath := w.flags["pool"]
	if poolPath != "" {
		pool, err = readPool(poolPath)
		if err != nil {
			return err
		}
		if err := describePool(out, pool); err != nil {
			return err
		}
		requested = &pool
	}

	var saved *config.Config
	if w.on("plan") {
		saved, _ = config.Load(layout.Config)
	} else if !w.on("check-macos") && !w.on("check-linux") {
		saved, err = resumeSetup(layout, requested)
		if err != nil {
			return err
		}
		if saved == nil {
			if err := freshHome(layout); err != nil {
				return err
			}
		}
	}

	report := setup.PreflightMacOS(ctx, layout.VMs, exe)
	host := hostinfo.Get()

	if w.on("check-macos") {
		return w.runCheckMacOS(ctx, layout, exe, host, report)
	}
	if w.on("check-linux") {
		return w.runCheckLinux(ctx, layout, exe, host, report, bundledHelper)
	}

	if saved != nil && !w.on("plan") {
		for _, name := range []string{"runners", "macos-baseline", "macos-source", "macos-runner-dir", "prepare-macos", "linux-baseline", "linux-helper", "linux-disk-gb", "app-key-file"} {
			if w.flags[name] != "" {
				return fmt.Errorf("cannot replace --%s when resuming a saved setup. Omit first-install inputs", name)
			}
		}
		_, _ = fmt.Fprintln(out, "Resuming the saved configuration. CI is off.")
		return w.verifyAndEnroll(ctx, layout, saved)
	}

	foreignSlots, err := w.foreignSlots(report)
	if err != nil {
		return err
	}
	enableMacOS, enableLinux, err := w.selectRunners(report, foreignSlots)
	if err != nil {
		return err
	}
	opts, err := w.sizingOptions(enableMacOS, enableLinux, foreignSlots)
	if err != nil {
		return err
	}
	sizing, sizeErr := setup.SizeMacOS(host, opts)
	if sizeErr == nil {
		if err := previewMacOSSetup(host, out, sizing, enableMacOS, enableLinux); err != nil {
			return err
		}
	}
	blocked := showChecks(out, report.Checks)
	if sizeErr != nil {
		return sizeErr
	}
	if w.on("plan") {
		return w.printMacOSPlan(report, enableMacOS, enableLinux, bundledHelper, blocked)
	}
	if blocked {
		return errors.New("resolve the marked prerequisites above and run bivouac setup again")
	}
	if err := ensureMacOSSetupHome(layout); err != nil {
		return err
	}

	// Validate non-interactive requirements before doing expensive VM work.
	if w.on("non-interactive") {
		var missing []string
		if poolPath == "" {
			missing = append(missing, "--pool")
		}
		if w.flags["app-key-file"] == "" {
			missing = append(missing, "--app-key-file")
		}
		if !w.on("save") {
			missing = append(missing, "--save")
		}
		if enableMacOS && w.flags["macos-baseline"] == "" && w.flags["macos-source"] == "" {
			missing = append(missing, "--macos-baseline or --macos-source")
		}
		if len(missing) > 0 {
			return fmt.Errorf("non-interactive setup requires %s. See bivouac setup --help", strings.Join(missing, ", "))
		}
	}

	pool, err = w.resolveMacOSPool(poolPath, pool, enableMacOS, enableLinux)
	if err != nil {
		return err
	}

	var macCfg, linuxCfg *config.VZ
	var macArchive, linuxArchive runner.Archive

	if enableMacOS {
		var baseline string
		baseline, macArchive, err = w.prepareMacOSBaseline(ctx, layout, exe, report, sizing)
		if err != nil {
			return err
		}
		macCfg = &config.VZ{Baseline: baseline}
	}
	if enableLinux {
		var baseline, helper string
		baseline, helper, linuxArchive, err = w.prepareLinuxARM64Baseline(ctx, layout, exe, report, sizing, bundledHelper)
		if err != nil {
			return err
		}
		linuxCfg = &config.VZ{GuestOS: "linux", Baseline: baseline, Helper: helper}
	}

	id := newID() + newID()
	data, err := sizing.Config(pool, id, macCfg, linuxCfg)
	if err != nil {
		return err
	}
	if err := w.finishWithStore(ctx, layout, data, secret.Default(), "macOS Keychain", 64<<10); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(out, "Local settings saved. CI is off.")
	_, _ = fmt.Fprintln(out, "To connect another Mac or Windows PC to this pool later, run: bivouac setup --export-pool pool.toml")

	c, err := config.Parse(data)
	if err != nil {
		return err
	}
	stores := (env{layout: layout}).runnerStores(c)
	if macArchive.Path != "" && stores["macos"] != nil {
		if err := stores["macos"].Seed(macArchive); err != nil {
			_, _ = fmt.Fprintln(out, "Could not seed the tested macOS runner archive; the manager will download and validate it automatically.")
		}
	}
	if linuxArchive.Path != "" && stores["linux"] != nil {
		if err := stores["linux"].Seed(linuxArchive); err != nil {
			_, _ = fmt.Fprintln(out, "Could not seed the tested Linux ARM64 runner archive; the manager will download and validate it automatically.")
		}
	}
	return w.verifyAndEnroll(ctx, layout, c)
}

func verifyMacOSBundle(dir string) (string, error) {
	if bundledLinuxHelperSHA256 == "" {
		return "", nil
	}
	path := filepath.Join(dir, "bivouac-linux-arm64")
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", errors.New("packaged bivouac-linux-arm64 is missing beside bivouac. Extract the complete macOS archive")
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	if hex.EncodeToString(h.Sum(nil)) != bundledLinuxHelperSHA256 {
		return "", errors.New("bivouac-linux-arm64 beside bivouac does not match this build's pinned SHA-256")
	}
	return path, nil
}

func ensureMacOSSetupHome(l paths.Layout) error {
	base := filepath.Dir(l.State)
	for _, dir := range []string{filepath.Dir(l.Config), base, l.State, l.BaselineInputs, l.VMs, l.Cache, l.Logs, l.Diagnostics, filepath.Join(base, "bin")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("create private Bivouac directory: %w", err)
		}
	}
	return nil
}

func (w wizard) foreignSlots(report setup.MacOSReport) (int, error) {
	if raw := w.flags["foreign-slots"]; raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 0 || n > 2 {
			return 0, errors.New("--foreign-slots must be 0, 1, or 2")
		}
		return n, nil
	}
	if report.TarteletRunning {
		return 1, nil
	}
	return 0, nil
}

func (w wizard) intFlag(name string) (int, error) {
	raw := w.flags[name]
	if raw == "" {
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("--%s must be a non-negative integer", name)
	}
	return n, nil
}

func (w wizard) sizingOptions(enableMacOS, enableLinux bool, foreignSlots int) (setup.MacOSOptions, error) {
	maxInst, err := w.intFlag("max-instances")
	if err != nil {
		return setup.MacOSOptions{}, err
	}
	cpu, err := w.intFlag("cpu")
	if err != nil {
		return setup.MacOSOptions{}, err
	}
	mem, err := w.intFlag("memory-gb")
	if err != nil {
		return setup.MacOSOptions{}, err
	}
	return setup.MacOSOptions{
		EnableMacOS:  enableMacOS,
		EnableLinux:  enableLinux,
		ForeignSlots: foreignSlots,
		MaxInstances: maxInst,
		CPU:          cpu,
		MemoryGB:     mem,
	}, nil
}

func (w wizard) selectRunners(report setup.MacOSReport, foreignSlots int) (macOS, linux bool, err error) {
	switch strings.ToLower(w.flags["runners"]) {
	case "both":
		return true, true, nil
	case "linux":
		return false, true, nil
	case "macos":
		return true, false, nil
	}
	if w.on("plan") || w.on("non-interactive") {
		if foreignSlots >= 2 {
			return false, true, nil
		}
		if w.on("non-interactive") && w.flags["macos-baseline"] == "" && w.flags["macos-source"] == "" {
			return false, true, nil
		}
		return true, true, nil
	}
	hasMacCandidate := false
	for _, b := range report.StoredBaselines {
		if b.OS == "darwin" {
			hasMacCandidate = true
		}
	}
	for _, t := range report.TartVMs {
		if t.OS == "darwin" {
			hasMacCandidate = true
		}
	}
	defaultChoice := "1"
	if foreignSlots >= 2 || !hasMacCandidate {
		defaultChoice = "2"
	}
	_, _ = fmt.Fprint(w.out, `Choose which GitHub Actions runners this Mac will host

  1  macOS + Linux ARM64
     Runs native macOS jobs (from a local/Tart VM baseline) and Linux ARM64 jobs
     (Ubuntu 24.04 built automatically with Docker and Git).

  2  Linux ARM64 only (fastest turnkey setup — no macOS VM needed)
     Builds a verified Ubuntu 24.04 ARM64 baseline automatically in ~2 minutes.

  3  macOS ARM64 only
     Runs native macOS jobs from an imported or local Tart macOS baseline.

Press Enter for the option in brackets.
`)
	for {
		v, err := w.ask("Runner targets (1, 2, or 3, --runners)", defaultChoice)
		if err != nil {
			return false, false, err
		}
		switch strings.ToLower(v) {
		case "1", "both":
			return true, true, nil
		case "2", "linux":
			return false, true, nil
		case "3", "macos":
			return true, false, nil
		}
		_, _ = fmt.Fprintln(w.out, "Choose 1 (both), 2 (linux), or 3 (macos).")
	}
}

func previewMacOSSetup(host hostinfo.Info, out io.Writer, s setup.MacOSSizing, enableMacOS, enableLinux bool) error {
	var b strings.Builder
	fmt.Fprintf(&b, "macOS Apple Silicon setup\n")
	fmt.Fprintf(&b, "Host           %d logical CPUs, %d GiB RAM\n", host.CPUs, host.MemoryBytes>>30)
	fmt.Fprintf(&b, "Host reserve   %d logical CPUs, %d GiB RAM\n", s.Budget.ReserveCPU, s.Budget.ReserveMemoryGB)
	if enableMacOS {
		fmt.Fprintf(&b, "macOS (VZ)     %d vCPUs, %d GiB RAM (%d of %d Apple macOS VM slot(s) available; foreign_slots=%d)\n",
			s.MacOSCPU, s.MacOSMemoryGB, s.AvailableMacVMs, s.HostVMLimit, s.ForeignSlots)
	}
	if enableLinux {
		fmt.Fprintf(&b, "Linux (VZ)     %d vCPUs, %d GiB RAM (Ubuntu 24.04 ARM64, rootless network, shared cache enabled)\n",
			s.LinuxCPU, s.LinuxMemoryGB)
	}
	fmt.Fprintf(&b, "Concurrency    up to %d active guest(s), automatic Actions runner updates enabled\n\n", s.Budget.MaxInstances)
	_, err := io.WriteString(out, b.String())
	return err
}

func (w wizard) printMacOSPlan(report setup.MacOSReport, enableMacOS, enableLinux bool, bundledHelper string, blocked bool) error {
	if enableLinux {
		diskReq, err := w.intFlag("linux-disk-gb")
		if err != nil {
			return err
		}
		if gb, err := setup.LinuxDiskGB(report.FreeBytes, diskReq); err != nil {
			_, _ = fmt.Fprintf(w.out, "FIX %-26s %v\n", "Linux disk plan", err)
			blocked = true
		} else {
			_, _ = fmt.Fprintf(w.out, "    %-26s %d GiB sparse Ubuntu 24.04 ARM64 baseline\n", "Linux disk plan", gb)
		}
		helper := w.flags["linux-helper"]
		if helper == "" {
			helper = bundledHelper
		}
		if helper == "" {
			if exe, err := os.Executable(); err == nil {
				cand := filepath.Join(filepath.Dir(exe), "bivouac-linux-arm64")
				if _, err := os.Stat(cand); err == nil {
					helper = cand
				}
			}
		}
		if helper != "" {
			_, _ = fmt.Fprintf(w.out, "    %-26s %s\n", "Linux guest helper", helper)
		} else {
			_, _ = fmt.Fprintf(w.out, "    %-26s not found beside bivouac (use packaged macOS bundle or pass --linux-helper)\n", "Linux guest helper")
		}
	}
	if len(report.StoredBaselines) > 0 {
		var names []string
		for _, b := range report.StoredBaselines {
			names = append(names, fmt.Sprintf("%s (%s)", b.Name, b.OS))
		}
		_, _ = fmt.Fprintf(w.out, "    %-26s %s\n", "Stored baselines", strings.Join(names, ", "))
	}
	if enableMacOS && len(report.TartVMs) > 0 {
		var names []string
		for _, t := range report.TartVMs {
			if t.OS == "darwin" {
				names = append(names, t.Name)
			}
		}
		if len(names) > 0 {
			_, _ = fmt.Fprintf(w.out, "    %-26s %s (~/.tart/vms)\n", "Local Tart macOS VMs", strings.Join(names, ", "))
		}
	}
	_, _ = fmt.Fprintln(w.out, "\nNo changes made. Guest boots and GitHub access were not tested.")
	if blocked {
		return errors.New("resolve the marked prerequisites before running bivouac setup")
	}
	return nil
}

func (w wizard) resolveMacOSPool(poolPath string, pool setup.Pool, enableMacOS, enableLinux bool) (setup.Pool, error) {
	if poolPath == "" {
		_, _ = fmt.Fprintln(w.out, "\nTo join an existing Windows or macOS pool, supply pool.toml (created with bivouac setup --export-pool pool.toml), or enter \"new\" to create a pool now.")
		defaultChoice := "pool.toml"
		if _, err := os.Stat(defaultChoice); errors.Is(err, os.ErrNotExist) {
			defaultChoice = "new"
		}
		choice, err := w.ask("Trusted pool file or \"new\"", defaultChoice)
		if err != nil {
			return setup.Pool{}, err
		}
		if strings.EqualFold(choice, "new") {
			pool, err = w.promptNewPool(false, false, enableMacOS, enableLinux)
			if err != nil {
				return setup.Pool{}, err
			}
			if err := describePool(w.out, pool); err != nil {
				return setup.Pool{}, err
			}
			return pool, nil
		}
		pool, err = readPool(choice)
		if err != nil {
			return setup.Pool{}, err
		}
		if err := describePool(w.out, pool); err != nil {
			return setup.Pool{}, err
		}
	}
	if raw := w.flags["macos-labels"]; raw != "" {
		pool.MacOSLabels = parseLabelCSV(raw)
	}
	if raw := w.flags["linux-labels"]; raw != "" {
		pool.LinuxARM64Labels = parseLabelCSV(raw)
	}
	// If reusing a Windows-only pool.toml on macOS, offer default macOS/Linux ARM64 labels interactively.
	if enableMacOS && len(pool.MacOSLabels) == 0 {
		if w.on("non-interactive") {
			return setup.Pool{}, errors.New("pool file has no macos_labels; add macos_labels to pool.toml or pass --macos-labels")
		}
		raw, err := w.ask("Pool file has no macos_labels yet; enter macOS routing labels", strings.Join(setup.DefaultMacOSLabels(), ","))
		if err != nil {
			return setup.Pool{}, err
		}
		pool.MacOSLabels = parseLabelCSV(raw)
	}
	if enableLinux && len(pool.LinuxARM64Labels) == 0 {
		if w.on("non-interactive") {
			return setup.Pool{}, errors.New("pool file has no linux_arm64_labels; add linux_arm64_labels to pool.toml or pass --linux-labels")
		}
		raw, err := w.ask("Pool file has no linux_arm64_labels yet; enter Linux ARM64 routing labels", strings.Join(setup.DefaultLinuxARM64Labels(), ","))
		if err != nil {
			return setup.Pool{}, err
		}
		pool.LinuxARM64Labels = parseLabelCSV(raw)
	}
	if err := pool.Validate(); err != nil {
		return setup.Pool{}, err
	}
	return pool, nil
}

func (w wizard) resolveLinuxHelperSource(exe, bundledHelper string) (string, error) {
	src := w.flags["linux-helper"]
	if src == "" {
		src = bundledHelper
	}
	if src == "" {
		cand := filepath.Join(filepath.Dir(exe), "bivouac-linux-arm64")
		if _, err := os.Stat(cand); err == nil {
			src = cand
		}
	}
	if src == "" {
		var err error
		src, err = w.value("linux-helper", "Path to static linux/arm64 bivouac helper binary", "")
		if err != nil {
			return "", fmt.Errorf("%w (build with: CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -o bivouac-linux-arm64 ./cmd/bivouac, or use the packaged macOS archive)", err)
		}
	}
	src, err := filepath.Abs(src)
	if err != nil {
		return "", err
	}
	if err := (vz.GuestRuntime{OS: "linux", Helper: src}).CheckHelper(); err != nil {
		return "", err
	}
	return src, nil
}

// stageLinuxHelper copies a validated static Linux ARM64 helper to a
// content-addressed path under <home>/bin so testing or upgrading a helper
// never overwrites an existing installation's pinned helper binary.
func stageLinuxHelper(layout paths.Layout, src string) (string, error) {
	digest, err := linuxguest.HelperSHA256(src)
	if err != nil {
		return "", err
	}
	binDir := filepath.Join(filepath.Dir(layout.State), "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return "", err
	}
	dst := filepath.Join(binDir, "bivouac-linux-arm64-"+digest[:16])
	if src == dst {
		return dst, nil
	}
	if existing, err := linuxguest.HelperSHA256(dst); err == nil && existing == digest {
		return dst, nil
	}
	in, err := os.Open(src)
	if err != nil {
		return "", err
	}
	defer func() { _ = in.Close() }()
	tmp, err := os.CreateTemp(binDir, ".helper-*")
	if err != nil {
		return "", err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := io.Copy(tmp, in); err != nil {
		_ = tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o755); err != nil { // #nosec G302 -- executable guest helper staged in owner-only 0700 directory.
		_ = tmp.Close()
		return "", err
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return "", err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return "", err
	}
	cleanup = false
	return dst, nil
}

func (w wizard) prepareLinuxARM64Baseline(ctx context.Context, layout paths.Layout, exe string, report setup.MacOSReport, sizing setup.MacOSSizing, bundledHelper string) (baseline, helper string, tested runner.Archive, err error) {
	srcHelper, err := w.resolveLinuxHelperSource(exe, bundledHelper)
	if err != nil {
		return "", "", runner.Archive{}, err
	}
	baseline = w.flags["linux-baseline"]
	if baseline == "" {
		baseline = vzrecipe.DefaultName
	}
	if strings.HasPrefix(baseline, config.NamePrefix) {
		return "", "", runner.Archive{}, fmt.Errorf("baseline name %q may not start with %q", baseline, config.NamePrefix)
	}
	// Check daemon liveness and disk headroom before mutating helper files or
	// building a baseline.
	if (control.Files{Dir: layout.State}).Alive() {
		return "", "", runner.Archive{}, control.ErrAlreadyRunning
	}
	needBuild := false
	if _, checkErr := vz.CheckRunnerBaseline(layout.VMs, baseline, "", vz.GuestRuntime{OS: "linux", Helper: srcHelper}); checkErr != nil {
		needBuild = true
	}
	var diskGB int
	if needBuild {
		diskReq, err := w.intFlag("linux-disk-gb")
		if err != nil {
			return "", "", runner.Archive{}, err
		}
		diskGB, err = setup.LinuxDiskGB(report.FreeBytes, diskReq)
		if err != nil {
			return "", "", runner.Archive{}, err
		}
	}
	helper, err = stageLinuxHelper(layout, srcHelper)
	if err != nil {
		return "", "", runner.Archive{}, err
	}
	if needBuild {
		_, _ = fmt.Fprintf(w.out, "\nBuilding Linux ARM64 baseline %q (%d GiB sparse disk)...\n", baseline, diskGB)
		_, replace := os.Stat(vm.Store(layout.VMs).Dir(baseline))
		err = vzbuild.Build(ctx, vzbuild.Options{
			Layout:   layout,
			Name:     baseline,
			Helper:   helper,
			DiskGB:   diskGB,
			CPU:      sizing.LinuxCPU,
			MemoryGB: sizing.LinuxMemoryGB,
			Replace:  replace == nil,
			Progress: w.out,
		})
		if err != nil {
			return "", "", runner.Archive{}, err
		}
		_, _ = fmt.Fprintf(w.out, "Built Linux ARM64 baseline %q.\n", baseline)
	} else {
		_, _ = fmt.Fprintf(w.out, "Using existing verified Linux ARM64 baseline %q.\n", baseline)
	}

	tested, _, err = w.probeVZBaseline(ctx, probeOptions{
		layout:    layout,
		vmsDir:    layout.VMs,
		guestType: "linux",
		baseline:  baseline,
		helper:    helper,
		cpu:       sizing.LinuxCPU,
		memGB:     sizing.LinuxMemoryGB,
	})
	if err != nil {
		return "", "", runner.Archive{}, err
	}
	return baseline, helper, tested, nil
}

func (w wizard) prepareMacOSBaseline(ctx context.Context, layout paths.Layout, exe string, report setup.MacOSReport, sizing setup.MacOSSizing) (baseline string, tested runner.Archive, err error) {
	baseline = w.flags["macos-baseline"]
	source := w.flags["macos-source"]
	runnerDir := w.flags["macos-runner-dir"]

	if baseline == "" && source == "" {
		baseline, source, err = w.chooseMacOSBaseline(report, exe)
		if err != nil {
			return "", runner.Archive{}, err
		}
	}
	if source != "" {
		if baseline == "" {
			base := strings.TrimSpace(filepath.Base(filepath.Clean(source)))
			if base == "" || base == "." || base == "/" || strings.HasPrefix(base, config.NamePrefix) {
				base = "ci-macos"
			}
			baseline = base
		}
		if strings.HasPrefix(baseline, config.NamePrefix) {
			return "", runner.Archive{}, fmt.Errorf("baseline name %q may not start with %q", baseline, config.NamePrefix)
		}
		if _, statErr := os.Lstat(vm.Store(layout.VMs).Dir(baseline)); !errors.Is(statErr, os.ErrNotExist) {
			return "", runner.Archive{}, fmt.Errorf("VM %q already exists in %s", baseline, layout.VMs)
		}
		if runnerDir == "" {
			runnerDir, err = w.value("macos-runner-dir", "Runner directory inside the macOS VM", "/Users/admin/actions-runner")
			if err != nil {
				return "", runner.Archive{}, err
			}
		}
		// Import into a temporary staging store first so we probe readiness,
		// runner delivery, and passwordless sudo before publishing the
		// immutable baseline manifest via RENAME_EXCL.
		stageRoot, err := newImportStageRoot(layout.VMs)
		if err != nil {
			return "", runner.Archive{}, err
		}
		defer func() { _ = os.RemoveAll(stageRoot) }()
		_, _ = fmt.Fprintf(w.out, "\nImporting macOS VM %s as %q (APFS copy-on-write when on the same volume)...\n", source, baseline)
		if err := vm.Store(stageRoot).Import(source, baseline, vm.Guest{AgentVersion: guestagent.Version, RunnerDir: runnerDir, Sudo: false}); err != nil {
			return "", runner.Archive{}, err
		}
		var hasSudo bool
		tested, hasSudo, err = w.probeVZBaseline(ctx, probeOptions{
			layout:       layout,
			vmsDir:       stageRoot,
			guestType:    "macos",
			baseline:     baseline,
			cpu:          sizing.MacOSCPU,
			memGB:        sizing.MacOSMemoryGB,
			foreignSlots: sizing.ForeignSlots,
			detectSudo:   true,
		})
		if err != nil {
			return "", runner.Archive{}, err
		}
		stagedBaseline := vm.Store(stageRoot).Dir(baseline)
		m, err := vm.ReadManifest(stagedBaseline)
		if err != nil {
			return "", runner.Archive{}, err
		}
		m.Guest.Sudo = hasSudo
		if err := vm.Store(layout.VMs).PublishImport(stagedBaseline, baseline, m); err != nil {
			return "", runner.Archive{}, err
		}
		_, _ = fmt.Fprintf(w.out, "Published verified macOS baseline %q (passwordless sudo: %t).\n", baseline, hasSudo)
	} else {
		if strings.HasPrefix(baseline, config.NamePrefix) {
			return "", runner.Archive{}, fmt.Errorf("baseline name %q may not start with %q", baseline, config.NamePrefix)
		}
		if _, err := vz.CheckRunnerBaseline(layout.VMs, baseline, "", vz.GuestRuntime{OS: "darwin"}); err != nil {
			return "", runner.Archive{}, err
		}
		tested, _, err = w.probeVZBaseline(ctx, probeOptions{
			layout:       layout,
			vmsDir:       layout.VMs,
			guestType:    "macos",
			baseline:     baseline,
			cpu:          sizing.MacOSCPU,
			memGB:        sizing.MacOSMemoryGB,
			foreignSlots: sizing.ForeignSlots,
		})
		if err != nil {
			return "", runner.Archive{}, err
		}
	}

	// Offer optional CI tuning (disabling Spotlight/Siri/background agents) if the baseline is imported and supports passwordless sudo.
	m, mErr := vm.ReadManifest(vm.Store(layout.VMs).Dir(baseline))
	if mErr == nil && m.Prepared == nil && m.Guest.Sudo {
		prepareNow, err := w.confirm("prepare-macos", fmt.Sprintf("Tune %q into %q by disabling background macOS services (~5 min)?", baseline, baseline+"-ci"), false)
		if err != nil {
			return "", runner.Archive{}, err
		}
		if prepareNow {
			target := baseline + "-ci"
			_, _ = fmt.Fprintf(w.out, "Preparing CI-tuned macOS baseline %q...\n", target)
			rep, err := vzbuild.Prepare(ctx, vzbuild.PrepareOptions{
				Layout:   layout,
				Source:   baseline,
				Target:   target,
				CPU:      sizing.MacOSCPU,
				MemoryGB: sizing.MacOSMemoryGB,
				Progress: w.out,
			})
			if err != nil {
				return "", runner.Archive{}, err
			}
			_, _ = fmt.Fprintf(w.out, "Prepared %q (macOS %s).\n", target, rep.OSBuild)
			baseline = target
		}
	}
	return baseline, tested, nil
}

func newImportStageRoot(vmsDir string) (string, error) {
	if err := os.MkdirAll(vmsDir, 0o700); err != nil {
		return "", err
	}
	stageRoot, err := os.MkdirTemp(vmsDir, ".i")
	if err != nil {
		return "", err
	}
	if vm.Store(stageRoot).CheckSocketPath() == nil {
		return stageRoot, nil
	}
	_ = os.RemoveAll(stageRoot)
	// Fallback to /tmp (same APFS Data volume on macOS) when vmsDir is near the 103-byte sun_path limit.
	return os.MkdirTemp("/tmp", "biv-i")
}

func (w wizard) chooseMacOSBaseline(report setup.MacOSReport, exe string) (baseline, source string, err error) {
	type choice struct {
		label    string
		baseline string
		source   string
	}
	var choices []choice
	for _, b := range report.StoredBaselines {
		if b.OS == "darwin" {
			tag := "already imported"
			if b.Prepared {
				tag = "CI-tuned baseline"
			}
			choices = append(choices, choice{label: fmt.Sprintf("%s (%s)", b.Name, tag), baseline: b.Name})
		}
	}
	for _, t := range report.TartVMs {
		if t.OS == "darwin" {
			choices = append(choices, choice{label: fmt.Sprintf("Import Tart VM %q (%s)", t.Name, t.Path), source: t.Path})
		}
	}
	if len(choices) > 0 {
		_, _ = fmt.Fprintln(w.out, "\nDiscovered macOS VMs:")
		for i, c := range choices {
			_, _ = fmt.Fprintf(w.out, "  %d  %s\n", i+1, c.label)
		}
		ans, err := w.ask("Select a macOS VM number, stored baseline name, or Tart VM directory path", "1")
		if err != nil {
			return "", "", err
		}
		if idx, err := strconv.Atoi(ans); err == nil && idx >= 1 && idx <= len(choices) {
			return choices[idx-1].baseline, choices[idx-1].source, nil
		}
		if info, err := os.Stat(ans); err == nil && info.IsDir() {
			return "", ans, nil
		}
		return ans, "", nil
	}
	_, _ = fmt.Fprintf(w.out, `
No macOS VM baseline found in bivouac or ~/.tart/vms.
To prepare a macOS baseline once (e.g. with Tart):
  1. Create or clone a macOS VM (for example: tart clone ghcr.io/cirruslabs/macos-sequoia-base:latest ci-macos)
  2. Boot it with this directory shared:
       tart run ci-macos --dir=bivouac:%s
  3. Inside the VM, run ONE command and shut down:
       sudo "/Volumes/My Shared Files/bivouac/%s" guest macos install-agent
       sudo shutdown -h now
  4. Re-run bivouac setup (or enter a Tart VM directory path below).
`, filepath.Dir(exe), filepath.Base(exe))
	path, err := w.value("macos-source", "Path to a stopped Tart-format macOS VM directory", "")
	if err != nil {
		return "", "", err
	}
	return "", path, nil
}

func (w wizard) runCheckMacOS(ctx context.Context, layout paths.Layout, exe string, host hostinfo.Info, report setup.MacOSReport) error {
	if showChecks(w.out, report.Checks) {
		return errors.New("resolve host prerequisites before macOS baseline validation")
	}
	foreignSlots, err := w.foreignSlots(report)
	if err != nil {
		return err
	}
	opts, err := w.sizingOptions(true, false, foreignSlots)
	if err != nil {
		return err
	}
	sizing, err := setup.SizeMacOS(host, opts)
	if err != nil {
		return err
	}
	if err := ensureMacOSSetupHome(layout); err != nil {
		return err
	}
	baseline, _, err := w.prepareMacOSBaseline(ctx, layout, exe, report, sizing)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(w.out, "Offline macOS check passed for baseline %q.\n", baseline)
	return nil
}

func (w wizard) runCheckLinux(ctx context.Context, layout paths.Layout, exe string, host hostinfo.Info, report setup.MacOSReport, bundledHelper string) error {
	if showChecks(w.out, report.Checks) {
		return errors.New("resolve host prerequisites before Linux ARM64 validation")
	}
	opts, err := w.sizingOptions(false, true, 0)
	if err != nil {
		return err
	}
	sizing, err := setup.SizeMacOS(host, opts)
	if err != nil {
		return err
	}
	if err := ensureMacOSSetupHome(layout); err != nil {
		return err
	}
	baseline, _, _, err := w.prepareLinuxARM64Baseline(ctx, layout, exe, report, sizing, bundledHelper)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(w.out, "Offline Linux ARM64 check passed for baseline %q.\n", baseline)
	return nil
}

type probeOptions struct {
	layout       paths.Layout
	vmsDir       string
	guestType    string
	baseline     string
	helper       string
	cpu          int
	memGB        int
	foreignSlots int
	detectSudo   bool
	runtime      vz.Runtime
	fetchRunner  func(context.Context, string, runner.Target, io.Writer) (runner.Archive, error)
}

// probeVZBaseline boots one disposable clone offline (never connecting to
// GitHub registrations), verifies either freshly delivered official Actions
// runner execution or an existing preinstalled Runner.Listener, optionally
// detects passwordless sudo, and fails if cleanup does not remove both the
// disposable VM and its state record.
func (w wizard) probeVZBaseline(ctx context.Context, opts probeOptions) (staged runner.Archive, hasSudo bool, retErr error) {
	if err := opts.layout.Ensure(); err != nil {
		return runner.Archive{}, false, err
	}
	target := runner.Target("osx-arm64")
	guestOS := "darwin"
	cfg := config.VZ{Baseline: opts.baseline, CPU: opts.cpu, MemoryGB: opts.memGB, HostVMLimit: 2, ForeignSlots: opts.foreignSlots}
	if opts.guestType == "linux" {
		target = "linux-arm64"
		guestOS = "linux"
		cfg = config.VZ{GuestOS: "linux", Baseline: opts.baseline, Helper: opts.helper, CPU: opts.cpu, MemoryGB: opts.memGB}
	}

	// Download and verify the official Actions runner BEFORE acquiring state
	// locks or creating instances.json, so an interrupted download never
	// leaves controller state behind in a fresh home.
	fetch := opts.fetchRunner
	if fetch == nil {
		fetch = downloadOfficialRunner
	}
	var dlErr error
	if a, err := fetch(ctx, opts.layout.BaselineInputs, target, w.out); err == nil {
		staged = a
	} else {
		if ctx.Err() != nil {
			return runner.Archive{}, false, ctx.Err()
		}
		dlErr = err
		_, _ = fmt.Fprintf(w.out, "Note: could not fetch latest %s runner archive (%v); checking baseline's preinstalled runner.\n", target, err)
	}

	lock, err := (control.Files{Dir: opts.layout.State}).Acquire()
	if err != nil {
		return runner.Archive{}, false, err
	}
	defer func() { _ = lock.Release() }()

	instancesPath := filepath.Join(opts.layout.State, "instances.json")
	_, statErr := os.Stat(instancesPath)
	hadInstances := statErr == nil

	records, err := state.Open(opts.layout.State, newID)
	if err != nil {
		return runner.Archive{}, false, err
	}
	if len(records.List()) != 0 {
		return runner.Archive{}, false, errors.New("existing active or retained guests found; finish cleanup before setup validation")
	}

	vmsDir := opts.vmsDir
	if vmsDir == "" {
		vmsDir = opts.layout.VMs
	}
	p, err := vz.New(opts.guestType, cfg, vz.GuestRuntime{OS: guestOS, Helper: opts.helper}, records.ControllerID(), vmsDir, opts.runtime, nil)
	if err != nil {
		if !hadInstances && len(records.List()) == 0 {
			_ = os.Remove(instancesPath)
		}
		return runner.Archive{}, false, err
	}
	p.SetRecords(records)

	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	id := "setup" + newID()
	name := config.NamePrefix + opts.guestType + "-" + id
	if err := records.Put(&state.Instance{ID: id, Provider: opts.guestType, Name: name, RunnerProbe: true, Phase: state.PhaseCreating, CreatedAt: time.Now(), CPU: opts.cpu, MemoryGB: opts.memGB}); err != nil {
		if !hadInstances && len(records.List()) == 0 {
			_ = os.Remove(instancesPath)
		}
		return runner.Archive{}, false, err
	}
	defer func() {
		var cleanupErr error
		c, done := context.WithTimeout(context.Background(), 45*time.Second)
		defer done()
		deleted := false
		st, stErr := p.Status(c, name)
		switch {
		case stErr != nil:
			cleanupErr = fmt.Errorf("status %s: %w", name, stErr)
		case !st.Exists:
			deleted = true
		case !st.Owned:
			cleanupErr = fmt.Errorf("refused cleanup of unowned VM %s", name)
		default:
			if st.Running {
				if stopErr := p.Stop(c, name, 15*time.Second); stopErr != nil {
					cleanupErr = errors.Join(cleanupErr, fmt.Errorf("stop %s: %w", name, stopErr))
				}
			}
			if delErr := p.Delete(c, name); delErr != nil && !errors.Is(delErr, provider.ErrNotFound) {
				cleanupErr = errors.Join(cleanupErr, fmt.Errorf("delete %s: %w", name, delErr))
			} else {
				deleted = true
			}
		}
		if deleted {
			if remErr := records.Remove(id); remErr != nil {
				cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove record %s: %w", id, remErr))
			} else if !hadInstances && len(records.List()) == 0 {
				if rmErr := os.Remove(instancesPath); rmErr != nil && !errors.Is(rmErr, os.ErrNotExist) {
					cleanupErr = errors.Join(cleanupErr, fmt.Errorf("remove empty state file: %w", rmErr))
				}
			}
		}
		if cleanupErr != nil {
			retErr = errors.Join(retErr, fmt.Errorf("disposable setup guest cleanup failed (inspect %s): %w", instancesPath, cleanupErr))
		}
	}()

	_, _ = fmt.Fprintf(w.out, "Testing disposable %s clone from %q offline...\n", opts.guestType, opts.baseline)
	spec := provider.Spec{
		Name:     name,
		Baseline: opts.baseline,
		CPU:      opts.cpu,
		MemoryMB: opts.memGB * 1024,
		Meta: provider.Metadata{
			ControllerID: records.ControllerID(),
			InstanceID:   id,
			CreatedAt:    time.Now().UTC().Format(time.RFC3339),
		},
	}
	if err := p.Create(probeCtx, spec); err != nil {
		return runner.Archive{}, false, err
	}
	if err := p.Start(probeCtx, name, io.Discard); err != nil {
		return runner.Archive{}, false, err
	}
	readyCtx := probeCtx
	if staged.Path != "" {
		readyCtx = runner.WithArchive(probeCtx, staged)
	}
	if err := p.WaitReady(readyCtx, name); err != nil {
		if guestOS == "darwin" {
			return runner.Archive{}, false, fmt.Errorf("macOS clone readiness failed (%w). Ensure the baseline has auto-login enabled and the bivouac guest agent installed (`sudo bivouac guest macos install-agent`)", err)
		}
		return runner.Archive{}, false, fmt.Errorf("linux clone readiness failed: %w", err)
	}
	verifiedVersion := staged.Version
	if staged.Path == "" {
		ver, probeErr := p.ProbeRunnerVersion(probeCtx, name)
		if probeErr != nil {
			return runner.Archive{}, false, fmt.Errorf("runner download failed (%w) and no working preinstalled runner was found in %q (%w)", dlErr, opts.baseline, probeErr)
		}
		verifiedVersion = ver
	}
	if guestOS == "darwin" && opts.detectSudo {
		if ok, checkErr := p.ProbeSudo(probeCtx, name); checkErr == nil {
			hasSudo = ok
		}
	}
	_, _ = fmt.Fprintf(w.out, "Verified %s clone readiness and Actions runner %s.\n", opts.guestType, verifiedVersion)
	return staged, hasSudo, nil
}

func downloadOfficialRunner(ctx context.Context, cacheDir string, target runner.Target, out io.Writer) (runner.Archive, error) {
	src := (runner.Source{}).Cycle()
	a, err := src.Resolve(ctx, target, "")
	if err != nil {
		return runner.Archive{}, err
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return runner.Archive{}, err
	}
	dest := filepath.Join(cacheDir, a.SHA256+".tar.gz")
	a.Path = dest
	if fi, err := os.Lstat(dest); err == nil && fi.Mode().IsRegular() && fi.Size() == a.Size {
		if f, err := os.Open(dest); err == nil {
			h := sha256.New()
			n, copyErr := io.Copy(h, io.LimitReader(f, a.Size+1))
			_ = f.Close()
			if copyErr == nil && n == a.Size && hex.EncodeToString(h.Sum(nil)) == a.SHA256 {
				return a, nil
			}
		}
	}
	_, _ = fmt.Fprintf(out, "Downloading verified GitHub Actions runner %s (%s)...\n", a.Version, target)
	tmp, err := os.CreateTemp(cacheDir, ".runner-*")
	if err != nil {
		return runner.Archive{}, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if err := src.Download(ctx, target, a, tmp); err != nil {
		_ = tmp.Close()
		return runner.Archive{}, err
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return runner.Archive{}, err
	}
	if err := os.Rename(tmpPath, dest); err != nil {
		return runner.Archive{}, err
	}
	cleanup = false
	return a, nil
}
