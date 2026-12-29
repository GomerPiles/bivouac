package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/provider/vz"
	"github.com/GomerPiles/bivouac/internal/vm"
	"github.com/GomerPiles/bivouac/internal/vzbuild"
	"github.com/GomerPiles/bivouac/internal/vzrecipe"
)

func baselineBuiltAt(m vm.Manifest) time.Time {
	if m.Build != nil {
		return m.Build.BuiltAt
	}
	if m.Prepared != nil {
		return m.Prepared.BuiltAt
	}
	return time.Time{}
}

func baselineAgeState(m vm.Manifest, maxAge time.Duration, now time.Time) (aged bool, ageDesc string) {
	built := baselineBuiltAt(m)
	if built.IsZero() {
		return false, "age unknown (pre-timestamp build)"
	}
	age := max(now.Sub(built), 0)
	days := int(age / (24 * time.Hour))
	if days > 0 {
		ageDesc = fmt.Sprintf("%dd old (built %s)", days, built.UTC().Format("2006-01-02"))
	} else {
		ageDesc = fmt.Sprintf("%dh old (built %s)", int(age/time.Hour), built.UTC().Format("2006-01-02"))
	}
	if maxAge > 0 && age > maxAge {
		return true, fmt.Sprintf("%s, exceeds max_age %s", ageDesc, maxAge)
	}
	return false, ageDesc
}

func linuxRefreshDiskGB(store, baseline string) int {
	m, err := vm.ReadManifest(vm.Store(store).Dir(baseline))
	if err != nil || m.Build == nil || m.Build.DiskBytes <= 0 {
		return 0
	}
	return int(m.Build.DiskBytes / vzrecipe.GiB)
}

func (e env) imageNeedsRefresh(cfg *config.Config, name string) (bool, string) {
	p, ok := cfg.Providers[name]
	if !ok || p.Type != "vz" || p.VZ == nil || p.ImageOS() != "linux" || !p.Image.AutoRefresh {
		return false, ""
	}
	store := e.layout.VMs
	if vzbuild.RollbackHeld(store, p.VZ.Baseline) {
		return false, ""
	}
	m, err := vm.ReadManifest(vm.Store(store).Dir(p.VZ.Baseline))
	if err != nil || m.Build == nil {
		return false, ""
	}
	if _, err := vz.CheckLinuxBaseline(store, p.VZ.Baseline, p.VZ.Helper, name); err != nil {
		return true, "stale recipe or helper"
	}
	if level, _ := profileState(m, p); level == "WARN" {
		return true, "image profile changed"
	}
	if m.Build.BuiltAt.IsZero() {
		return true, "baseline predates build timestamps"
	}
	if time.Since(m.Build.BuiltAt) >= p.Image.EffectiveRefreshInterval() {
		return true, "refresh interval elapsed"
	}
	return false, ""
}

func (e env) autoRefreshImage(ctx context.Context, cfg *config.Config, name string) error {
	p, ok := cfg.Providers[name]
	if !ok || p.Type != "vz" || p.VZ == nil || p.ImageOS() != "linux" {
		return fmt.Errorf("auto-refresh is supported only for Linux vz providers")
	}
	helper, err := filepath.Abs(p.VZ.Helper)
	if err != nil {
		return err
	}
	return vzbuild.Build(ctx, vzbuild.Options{
		Layout:   e.layout,
		Name:     p.VZ.Baseline,
		Helper:   helper,
		DiskGB:   linuxRefreshDiskGB(e.layout.VMs, p.VZ.Baseline),
		LiveSwap: true,
		Network:  p.VZ.Network,
		Profile:  p.Image.Options(),
	})
}

func (e env) imageStatus(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("image status", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	providerName := fs.String("provider", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	cfg, err := e.loadConfig("")
	if err != nil {
		return err
	}
	names := cfg.ProviderNames()
	if *providerName != "" {
		if _, ok := cfg.Providers[*providerName]; !ok {
			return fmt.Errorf("no provider %q", *providerName)
		}
		names = []string{*providerName}
	}
	now := time.Now().UTC()
	for _, name := range names {
		p := cfg.Providers[name]
		switch p.Type {
		case "winsandbox":
			_, _ = fmt.Fprintf(out, "%s (winsandbox): tracks host Windows Sandbox OS automatically\n", name)
		case "hcs":
			_, _ = fmt.Fprintf(out, "%s (hcs): image %q (config only; image files, age, and drift are not checked on Windows; see docs/operations.md)\n", name, p.HCS.Image)
		case "crosvm":
			_, _ = fmt.Fprintf(out, "%s (crosvm): baseline %q (config only; image files, age, and drift are not checked on Windows; see docs/crosvm.md)\n", name, p.Crosvm.BaselineName)
		case "vz":
			e.printVZImageStatus(out, name, p, now)
		}
	}
	return nil
}

func (e env) printVZImageStatus(out io.Writer, name string, p config.Provider, now time.Time) {
	store := e.layout.VMs
	baseline := p.VZ.Baseline
	guest := vz.GuestRuntime{OS: p.ImageOS(), Helper: p.VZ.Helper}
	m, checkErr := vz.CheckRunnerBaseline(store, baseline, name, guest)
	if checkErr != nil {
		if rawM, readErr := vm.ReadManifest(vm.Store(store).Dir(baseline)); readErr == nil {
			m = rawM
		} else {
			_, _ = fmt.Fprintf(out, "%s (vz/%s): baseline %q MISSING (%v)\n", name, p.ImageOS(), baseline, checkErr)
			return
		}
	}
	state := "current"
	var notes []string
	if checkErr != nil {
		state = "stale"
		notes = append(notes, checkErr.Error())
	}
	if level, detail := profileState(m, p); level == "WARN" {
		if state == "current" {
			state = "stale"
		}
		notes = append(notes, detail)
	}
	aged, ageDesc := baselineAgeState(m, p.Image.MaxAge.Duration, now)
	if aged && state == "current" {
		state = "aged"
	}
	_, _ = fmt.Fprintf(out, "%s (vz/%s): baseline %q — %s (%s)\n", name, p.ImageOS(), baseline, state, ageDesc)
	for _, n := range notes {
		_, _ = fmt.Fprintf(out, "  drift:        %s\n", n)
	}
	if p.Image.AutoRefresh {
		if vzbuild.RollbackHeld(store, baseline) {
			_, _ = fmt.Fprintf(out, "  auto_refresh: paused (held after rollback; run `bivouac image refresh --provider %s` to resume)\n", name)
		} else {
			_, _ = fmt.Fprintf(out, "  auto_refresh: enabled (every %s, idle blue/green)\n", p.Image.EffectiveRefreshInterval())
		}
	}
	if prevM, ok := vzbuild.PreviousBaseline(store, baseline); ok {
		_, prevAge := baselineAgeState(prevM, 0, now)
		_, _ = fmt.Fprintf(out, "  rollback:     available (%s; run `bivouac image rollback --provider %s`)\n", prevAge, name)
	} else {
		_, _ = fmt.Fprintln(out, "  rollback:     none")
	}
}

func (e env) imageRefresh(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("image refresh", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	providerName := fs.String("provider", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return errUsage
	}
	cfg, err := e.loadConfig("")
	if err != nil {
		return err
	}
	name := *providerName
	if name == "" {
		names := cfg.ProviderNames()
		if len(names) != 1 {
			return fmt.Errorf("select --provider (configured providers: %s)", listOrNone(names))
		}
		name = names[0]
	}
	p, ok := cfg.Providers[name]
	if !ok {
		return fmt.Errorf("no provider %q", name)
	}
	switch p.Type {
	case "winsandbox":
		_, err := fmt.Fprintln(out, "Windows Sandbox tracks the host Windows OS automatically; no image refresh needed.")
		return err
	case "hcs":
		return errors.New(`HCS image refresh is manual and elevated; follow "Direct HCS image factory" and "Coordinated HCS cutover and rollback" in docs/operations.md`)
	case "crosvm":
		return errors.New(`crosvm image refresh is manual; follow "Prepared images" in docs/crosvm.md`)
	case "vz":
		f := imageBuildFlags{provider: name, live: true}
		switch p.ImageOS() {
		case "linux":
			f.linux.Helper, f.linux.Network, f.linux.Profile = p.VZ.Helper, p.VZ.Network, p.Image.Options()
			f.linux.DiskGB = linuxRefreshDiskGB(e.layout.VMs, p.VZ.Baseline)
			return e.linuxImage(ctx, f, p.VZ.Baseline, p.VZ.Baseline, out)
		case "darwin":
			return e.macOSImage(ctx, f, p, p.VZ.Baseline, out)
		}
	}
	return fmt.Errorf("%s providers have no image refresh", p.Type)
}

func (e env) imageRollback(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("image rollback", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	providerName := fs.String("provider", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 1 {
		return errUsage
	}
	target := fs.Arg(0)
	if target == "" {
		cfg, err := e.loadConfig("")
		if err != nil {
			return err
		}
		_, p, err := imageProvider(cfg, *providerName)
		if err != nil {
			return err
		}
		target = p.VZ.Baseline
	}
	restored, err := vzbuild.Rollback(ctx, e.layout, target)
	if err != nil {
		return err
	}
	_, ageDesc := baselineAgeState(restored, 0, time.Now().UTC())
	_, err = fmt.Fprintf(out, "rolled back baseline %q in %s (%s)\n", target, e.layout.VMs, ageDesc)
	return err
}
