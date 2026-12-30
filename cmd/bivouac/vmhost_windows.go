//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"github.com/GomerPiles/bivouac/internal/driverimage"
	"github.com/GomerPiles/bivouac/internal/redact"
	"github.com/GomerPiles/bivouac/internal/vmhost"
	"github.com/GomerPiles/bivouac/internal/winhost"
	"golang.org/x/sys/windows/svc"
)

// vmhostCmd runs or manages the privileged VM host. Only run, service,
// install and uninstall need elevation; start, stop and status use the rights
// the installer granted.
func vmhostCmd(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errUsage
	}
	fs := flag.NewFlagSet("vmhost "+args[0], flag.ContinueOnError)
	configPath := fs.String("config", "", "administrator-protected VM host configuration")
	prune := fs.Bool("prune", false, "remove unused published GPU image generations")
	includeFailed := fs.Bool("include-failed", false, "also remove detached failed GPU preparation workspaces (with --prune)")
	keep := fs.Int("keep", driverimage.DefaultKeep, "number of newest published GPU image generations to retain per base")
	if fs.Parse(args[1:]) != nil || fs.NArg() != 0 {
		return errUsage
	}
	if args[0] != "gpu-cache" && (*prune || *includeFailed || *keep != driverimage.DefaultKeep) {
		return errUsage
	}
	switch args[0] {
	case "run":
		cfg, _, err := loadVMHostConfig(*configPath)
		if err != nil {
			return err
		}
		return vmhost.Run(ctx, cfg, slog.New(slog.NewTextHandler(redact.NewWriter(os.Stderr), nil)))
	case "service":
		if is, err := svc.IsWindowsService(); err != nil || !is {
			return errors.New("vmhost service runs only under the service control manager; use vmhost run in a shell")
		}
		cfg, _, err := loadVMHostConfig(*configPath)
		if err != nil {
			return err
		}
		// The log lives in the root, so create or check the root before writing.
		if err := vmhost.ProtectedRoot(cfg.Root); err != nil {
			return err
		}
		log, closeLog, err := vmhostLog(cfg.Root)
		if err != nil {
			return err
		}
		defer closeLog()
		return vmhost.RunService(cfg, log)
	case "install":
		cfg, abs, err := loadVMHostConfig(*configPath)
		if err != nil {
			return err
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if err = vmhost.Install(exe, abs, cfg); err != nil {
			return err
		}
		_, err = fmt.Fprintln(out, "VM host service installed (manual start; bivouac on starts it)")
		return err
	case "uninstall":
		if *configPath != "" {
			return errUsage
		}
		return vmhost.Uninstall()
	case "start", "stop":
		if *configPath != "" {
			return errUsage
		}
		waitCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
		defer cancel()
		if args[0] == "start" {
			return vmhost.StartService(waitCtx)
		}
		return vmhost.StopService(waitCtx)
	case "status":
		if *configPath != "" {
			return errUsage
		}
		return vmhostStatus(ctx, out)
	case "gpu-cache":
		return vmhostGPUCache(*configPath, *prune, *includeFailed, *keep, out)
	}
	return errUsage
}

func vmhostGPUCache(configPath string, prune, includeFailed bool, keep int, out io.Writer) error {
	if includeFailed && !prune {
		return errors.New("--include-failed requires --prune")
	}
	cfg, _, err := loadVMHostConfig(configPath)
	if err != nil {
		return err
	}
	if !cfg.GPUDriverCache {
		return errors.New("gpu_driver_cache is not enabled in this VM host configuration")
	}
	cache, err := driverimage.Open(filepath.Join(cfg.Root, "gpu-images"))
	if err != nil {
		return err
	}
	defer func() { _ = cache.Close() }()
	e := json.NewEncoder(out)
	e.SetIndent("", "  ")
	if !prune {
		st, err := cache.Status()
		if err != nil {
			return err
		}
		return e.Encode(st)
	}
	inUse, err := vmhost.RetainedImages(cfg.Root, cfg.Controller)
	if err != nil {
		return err
	}
	pubRes, pubErr := cache.Prune(inUse, keep)
	report := map[string]any{"published": pubRes}
	var failErr error
	if includeFailed {
		var failRes driverimage.PruneResult
		failRes, failErr = cache.PruneFailed(inUse)
		report["failed"] = failRes
	}
	return errors.Join(e.Encode(report), pubErr, failErr)
}

func loadVMHostConfig(path string) (vmhost.Config, string, error) {
	if path == "" {
		return vmhost.Config{}, "", errors.New("--config is required")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return vmhost.Config{}, "", err
	}
	// Every value bounds unprivileged callers, so none may be user-editable.
	if err = winhost.CheckProtected(abs); err != nil {
		return vmhost.Config{}, "", fmt.Errorf("VM host configuration must be administrator-protected: %w", err)
	}
	f, err := os.Open(abs)
	if err != nil {
		return vmhost.Config{}, "", err
	}
	defer func() { _ = f.Close() }()
	cfg, err := vmhost.DecodeConfig(f)
	return cfg, abs, err
}

// vmhostLog appends redacted structured logs beside the journal. A log over
// 16 MiB at startup is kept as one previous file.
func vmhostLog(root string) (*slog.Logger, func(), error) {
	path := filepath.Join(root, "vmhost.log")
	if info, err := os.Stat(path); err == nil && info.Size() > 16<<20 {
		_ = os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return nil, nil, err
	}
	sink := redact.NewWriter(f)
	return slog.New(slog.NewJSONHandler(sink, nil)), func() { _ = sink.Close(); _ = f.Close() }, nil
}

func vmhostStatus(ctx context.Context, out io.Writer) error {
	installed, state, err := vmhost.ServiceState()
	if err != nil {
		return err
	}
	report := map[string]any{"service_installed": installed}
	if installed {
		report["service_running"] = state == svc.Running
	}
	callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if info, err := vmhost.NewClient().Info(callCtx); err == nil {
		report["serving"] = true
		report["info"] = info
	} else {
		report["serving"] = false
	}
	e := json.NewEncoder(out)
	e.SetIndent("", "  ")
	return e.Encode(report)
}
