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

	"github.com/GomerPiles/bivouac/internal/vm"
	"github.com/GomerPiles/bivouac/internal/vzbuild"
	"github.com/GomerPiles/bivouac/internal/vzrecipe"
)

func (e env) vzBuildBaseline(ctx context.Context, args []string) error {
	o := vzbuild.Options{Layout: e.layout}
	var providerName string
	fs := flag.NewFlagSet("vz build-baseline", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.Recipe, "recipe", "", "")
	fs.StringVar(&providerName, "provider", "", "")
	fs.StringVar(&o.Helper, "helper", "", "")
	fs.StringVar(&o.Image, "image", "", "")
	fs.StringVar(&o.RunnerArchive, "runner-archive", "", "")
	fs.IntVar(&o.DiskGB, "disk-gb", 0, "")
	fs.IntVar(&o.CPU, "cpu", 0, "")
	fs.IntVar(&o.MemoryGB, "memory-gb", 0, "")
	fs.BoolVar(&o.Replace, "replace", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 1 {
		return errUsage
	}
	if fs.NArg() == 1 {
		o.Name = fs.Arg(0)
	}
	if providerName != "" && o.Helper != "" {
		return errors.New("choose --provider or --helper")
	}
	if o.Helper != "" {
		// Explicit helper dispatch needs no host config or GitHub credentials.
		var err error
		o.Helper, err = filepath.Abs(o.Helper)
		if err != nil {
			return err
		}
	} else {
		cfg, err := e.loadConfig("")
		if err != nil {
			return err
		}
		if providerName == "" {
			for _, name := range cfg.ProviderNames() {
				p := cfg.Providers[name]
				if p.Type == "vz" && p.VZ != nil && p.VZ.RunnerOS() == "linux" {
					if providerName != "" {
						return errors.New("multiple Linux VZ providers; select --provider or --helper")
					}
					providerName = name
				}
			}
		}
		p, ok := cfg.Providers[providerName]
		if !ok || p.Type != "vz" || p.VZ == nil || p.VZ.RunnerOS() != "linux" {
			return errors.New("select a Linux VZ --provider or supply --helper")
		}
		o.Helper = p.VZ.Helper
		o.Network = p.VZ.Network
		if o.Name == "" {
			o.Name = p.VZ.Baseline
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
	fmt.Printf("built baseline %q in %s\n", o.Name, e.layout.VMs)
	return nil
}

// vzPrepare prepares a macOS baseline with the provider's CI profile.
func (e env) vzPrepare(ctx context.Context, args []string) error {
	var providerName, source string
	var replace bool
	fs := flag.NewFlagSet("vz prepare", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&providerName, "provider", "", "")
	fs.StringVar(&source, "source", "", "")
	fs.BoolVar(&replace, "replace", false, "")
	if err := fs.Parse(args); err != nil || fs.NArg() > 1 {
		return errors.New("usage: bivouac vz prepare [--provider NAME] [--source BASELINE] [--replace] [TARGET]")
	}
	cfg, err := e.loadConfig("")
	if err != nil {
		return err
	}
	if providerName == "" {
		for _, name := range cfg.ProviderNames() {
			p := cfg.Providers[name]
			if p.Type == "vz" && p.VZ != nil && p.VZ.RunnerOS() == "darwin" {
				if providerName != "" {
					return errors.New("multiple macOS VZ providers; select --provider")
				}
				providerName = name
			}
		}
	}
	p, ok := cfg.Providers[providerName]
	if !ok || p.Type != "vz" || p.VZ == nil || p.VZ.RunnerOS() != "darwin" {
		return errors.New("select a macOS VZ --provider")
	}
	target := p.VZ.Baseline
	if fs.NArg() == 1 {
		target = fs.Arg(0)
	}
	source, err = prepareSource(vm.Store(e.layout.VMs), source, target)
	if err != nil {
		return err
	}
	o := vzbuild.PrepareOptions{
		Layout: e.layout, Source: source, Target: target, Replace: replace,
		Profile: p.VZ.Prepare.Options(), CPU: p.VZ.CPU, MemoryGB: p.VZ.MemoryGB,
		Network: p.VZ.Network, SettleTimeout: p.VZ.Prepare.SettleTimeout.Duration, Progress: os.Stdout,
	}
	rep, err := vzbuild.Prepare(ctx, o)
	if err != nil {
		return err
	}
	fmt.Printf("prepared %q from %q (macOS %s): off %s; kept %s\n", target, source, rep.OSBuild, listOrNone(rep.Plan.Off), listOrNone(rep.Plan.Keep))
	if len(rep.StillRunning) > 0 {
		fmt.Printf("still running after reboot (System Integrity Protection may keep them): %s\n", strings.Join(rep.StillRunning, ", "))
	}
	if target != p.VZ.Baseline {
		fmt.Printf("set providers.%s.vz.baseline = %q and restart the daemon to use it\n", providerName, target)
	}
	return nil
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
		return "", fmt.Errorf("baseline %q is imported, and imported baselines are never replaced; prepare it into a new name: bivouac vz prepare --source %s %s-ci", target, target, target)
	}
	return m.Prepared.Source, nil
}

func listOrNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}
