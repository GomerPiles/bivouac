package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/guesttune"
	"github.com/GomerPiles/bivouac/internal/vm"
	"github.com/GomerPiles/bivouac/internal/vzbuild"
	"github.com/GomerPiles/bivouac/internal/vzrecipe"
)

const imageUsage = `usage: bivouac image build [--provider NAME] [--replace|--live] [TARGET]
         macOS: [--source BASELINE]
         Linux: [--recipe NAME] [--helper PATH] [--image FILE] [--runner-archive FILE] [--disk-gb N] [--cpu N] [--memory-gb N]
       bivouac image status [--provider NAME]
       bivouac image refresh [--provider NAME]
       bivouac image rollback [--provider NAME] [TARGET]
       bivouac image inspect [--provider NAME] [BASELINE]
       bivouac image cleanup
       bivouac image build|inspect|cleanup --config FILE ...   (HCS image factory)`

// imageCmd builds, inspects, refreshes, rolls back and cleans up provider baselines.
// Each backend keeps its own mechanism; the command, profile config and provenance are shared.
func (e env) imageCmd(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New(imageUsage)
	}
	switch args[0] {
	case "build":
		return e.imageBuild(ctx, args[1:], out)
	case "status":
		return e.imageStatus(args[1:], out)
	case "refresh":
		return e.imageRefresh(ctx, args[1:], out)
	case "rollback":
		return e.imageRollback(ctx, args[1:], out)
	case "inspect":
		return e.imageInspect(args[1:], out)
	case "cleanup":
		if len(args) != 1 {
			return errors.New(imageUsage)
		}
		warnings, err := vzbuild.Cleanup(ctx, e.layout)
		for _, w := range warnings {
			_, _ = fmt.Fprintf(out, "retained: %v\n", w)
		}
		if err == nil {
			_, err = fmt.Fprintln(out, "no interrupted image build remains")
			if len(warnings) != 0 {
				err = errors.New("unrecognized factory state was retained")
			}
		}
		return err
	}
	return errors.New(imageUsage)
}

// imageProvider resolves --provider, or the only provider whose images take
// a profile.
func imageProvider(cfg *config.Config, name string) (string, config.Provider, error) {
	if name == "" {
		var names []string
		for _, n := range cfg.ProviderNames() {
			if cfg.Providers[n].ImageOS() != "" {
				names = append(names, n)
			}
		}
		if len(names) != 1 {
			return "", config.Provider{}, fmt.Errorf("select --provider (image providers: %s)", listOrNone(names))
		}
		name = names[0]
	}
	p, ok := cfg.Providers[name]
	switch {
	case !ok:
		return "", p, fmt.Errorf("no provider %q", name)
	case p.Type == "hcs":
		return "", p, errors.New("HCS images come from the VM host's administrator image config: bivouac image build --config FILE")
	case p.Type == "crosvm":
		return "", p, errors.New("crosvm images are built with bivouac crosvm build-image")
	case p.ImageOS() == "":
		return "", p, fmt.Errorf("%s providers have no image build", p.Type)
	}
	return name, p, nil
}

type imageBuildFlags struct {
	provider, source string
	replace, live    bool
	linux            vzbuild.Options
}

func parseImageBuild(args []string) (imageBuildFlags, string, error) {
	var f imageBuildFlags
	fs := flag.NewFlagSet("image build", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&f.provider, "provider", "", "")
	fs.BoolVar(&f.replace, "replace", false, "")
	fs.BoolVar(&f.live, "live", false, "")
	fs.StringVar(&f.source, "source", "", "")
	fs.StringVar(&f.linux.Recipe, "recipe", "", "")
	fs.StringVar(&f.linux.Helper, "helper", "", "")
	fs.StringVar(&f.linux.Image, "image", "", "")
	fs.StringVar(&f.linux.RunnerArchive, "runner-archive", "", "")
	fs.IntVar(&f.linux.DiskGB, "disk-gb", 0, "")
	fs.IntVar(&f.linux.CPU, "cpu", 0, "")
	fs.IntVar(&f.linux.MemoryGB, "memory-gb", 0, "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 1 {
		return f, "", errUsage
	}
	return f, fs.Arg(0), nil
}

func (f imageBuildFlags) linuxOnly() bool {
	o := f.linux
	return o.Recipe != "" || o.Helper != "" || o.Image != "" || o.RunnerArchive != "" || o.DiskGB != 0 || o.CPU != 0 || o.MemoryGB != 0
}

func (e env) imageBuild(ctx context.Context, args []string, out io.Writer) error {
	f, target, err := parseImageBuild(args)
	if err != nil {
		return err
	}
	if f.provider != "" && f.linux.Helper != "" {
		return errors.New("choose --provider or --helper")
	}
	if f.linux.Helper != "" {
		// Explicit helper dispatch needs no host config or GitHub credentials
		// and applies the default Linux profile.
		if f.source != "" {
			return errors.New("--source applies to macOS baselines")
		}
		return e.linuxImage(ctx, f, "", target, out)
	}
	cfg, err := e.loadConfig("")
	if err != nil {
		return err
	}
	name, p, err := imageProvider(cfg, f.provider)
	if err != nil {
		return err
	}
	f.provider = name
	switch p.ImageOS() {
	case "linux":
		if f.source != "" {
			return errors.New("--source applies to macOS baselines")
		}
		f.linux.Helper, f.linux.Network, f.linux.Profile = p.VZ.Helper, p.VZ.Network, p.Image.Options()
		if target == "" {
			target = p.VZ.Baseline
		}
		return e.linuxImage(ctx, f, p.VZ.Baseline, target, out)
	case "darwin":
		if f.linuxOnly() {
			return errors.New("--recipe, --helper, --image, --runner-archive, --disk-gb, --cpu and --memory-gb apply to Linux baselines")
		}
		return e.macOSImage(ctx, f, p, target, out)
	}
	return fmt.Errorf("%s providers have no image build", p.Type)
}

func (e env) linuxImage(ctx context.Context, f imageBuildFlags, configured, target string, out io.Writer) error {
	o := f.linux
	o.Layout, o.Name, o.Replace, o.LiveSwap, o.Progress = e.layout, target, f.replace, f.live, out
	if o.Helper != "" {
		var err error
		if o.Helper, err = filepath.Abs(o.Helper); err != nil {
			return err
		}
	}
	if err := vzbuild.Build(ctx, o); err != nil {
		return err
	}
	if o.Name == "" {
		recipe := o.Recipe
		if recipe == "" {
			recipe = vzrecipe.DefaultName
		}
		r, err := vzrecipe.Lookup(recipe)
		if err != nil {
			return err
		}
		o.Name = r.DefaultBaseline
	}
	_, err := fmt.Fprintf(out, "built baseline %q in %s\n", o.Name, e.layout.VMs)
	if err == nil && f.provider != "" && o.Name != configured && configured != "" {
		_, err = fmt.Fprintf(out, "set providers.%s.vz.baseline = %q and restart the daemon to use it\n", f.provider, o.Name)
	}
	return err
}

// macOSImage prepares an imported macOS baseline with the provider's profile.
func (e env) macOSImage(ctx context.Context, f imageBuildFlags, p config.Provider, target string, out io.Writer) error {
	if target == "" {
		target = p.VZ.Baseline
	}
	source, err := prepareSource(vm.Store(e.layout.VMs), f.source, target)
	if err != nil {
		return err
	}
	o := vzbuild.PrepareOptions{
		Layout: e.layout, Source: source, Target: target, Replace: f.replace, LiveSwap: f.live,
		Profile: p.Image.Options(), CPU: p.VZ.CPU, MemoryGB: p.VZ.MemoryGB,
		Network: p.VZ.Network, SettleTimeout: p.Image.SettleTimeout.Duration, Progress: out,
	}
	rep, err := vzbuild.Prepare(ctx, o)
	if err != nil {
		return err
	}
	if _, err = fmt.Fprintf(out, "prepared %q from %q (macOS %s): off %s; kept %s\n", target, source, rep.OSBuild, listOrNone(rep.Plan.Off), listOrNone(rep.Plan.Keep)); err != nil {
		return err
	}
	if len(rep.StillRunning) > 0 {
		if _, err = fmt.Fprintf(out, "still running after reboot (System Integrity Protection may keep them): %s\n", strings.Join(rep.StillRunning, ", ")); err != nil {
			return err
		}
	}
	if target != p.VZ.Baseline {
		_, err = fmt.Fprintf(out, "set providers.%s.vz.baseline = %q and restart the daemon to use it\n", f.provider, target)
	}
	return err
}

// prepareSource defaults the source to the one a prepared target records, so
// re-preparing after a profile change always starts from the imported image.
func prepareSource(store vm.Store, source, target string) (string, error) {
	if source != "" {
		return source, nil
	}
	m, err := vm.ReadManifest(store.Dir(target))
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "", fmt.Errorf("baseline %q does not exist; name the imported baseline to prepare with --source", target)
	case err != nil:
		return "", err
	case m.Prepared == nil:
		return "", fmt.Errorf("baseline %q is imported, and imported baselines are never replaced; prepare it into a new name: bivouac image build --source %s %s-ci", target, target, target)
	}
	return m.Prepared.Source, nil
}

// imageInspect reports a baseline's provenance and whether it carries the
// provider's configured profile.
func (e env) imageInspect(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("image inspect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	providerName := fs.String("provider", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 1 {
		return errUsage
	}
	cfg, err := e.loadConfig("")
	if err != nil {
		return err
	}
	name, p, err := imageProvider(cfg, *providerName)
	if err != nil {
		return err
	}
	baseline := p.VZ.Baseline
	if fs.NArg() == 1 {
		baseline = fs.Arg(0)
	}
	m, err := vm.ReadManifest(vm.Store(e.layout.VMs).Dir(baseline))
	if err != nil {
		return err
	}
	lines := []string{fmt.Sprintf("baseline %s (%s/%s, provider %s)", baseline, m.OS, m.Arch, name)}
	switch {
	case m.Build != nil:
		lines = append(lines, fmt.Sprintf("built from recipe %s, helper %s", m.Build.Recipe, m.Build.HelperSHA256[:12]))
	case m.Prepared != nil:
		lines = append(lines, fmt.Sprintf("prepared from %s on macOS %s", m.Prepared.Source, m.Prepared.OSBuild))
	default:
		lines = append(lines, "imported")
	}
	level, detail := profileState(m, p)
	lines = append(lines, fmt.Sprintf("profile: %s (%s)", detail, strings.ToLower(level)))
	_, err = fmt.Fprintln(out, strings.Join(lines, "\n"))
	return err
}

// profileState compares a baseline's recorded image profile with the
// provider's configured one. Untuned baselines work; they do more background
// work in every guest.
func profileState(m vm.Manifest, p config.Provider) (string, string) {
	plan, err := guesttune.Resolve(m.OS, p.Image.Options())
	if err != nil {
		return "FAIL", err.Error()
	}
	var digest, origin string
	switch {
	case m.Prepared != nil:
		digest, origin = m.Prepared.ProfileSHA256, fmt.Sprintf("prepared from %q", m.Prepared.Source)
	case m.Build != nil && m.Build.ProfileSHA256 != "":
		digest, origin = m.Build.ProfileSHA256, "built"
	case m.Build != nil:
		return "WARN", "built before image profiles; rebuild with bivouac image build --replace"
	case m.OS == "darwin":
		return "WARN", "imported, not prepared: each guest repeats first-boot background work; see bivouac image build"
	default:
		return "WARN", "imported without the image profile; bivouac image build makes a tuned baseline"
	}
	if digest != plan.SHA256() {
		return "WARN", origin + " with a different profile; rerun bivouac image build --replace"
	}
	return "PASS", origin + " with the configured profile"
}

func listOrNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}
