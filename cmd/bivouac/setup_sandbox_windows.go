//go:build windows && amd64

package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/provider/winsandbox"
	"github.com/GomerPiles/bivouac/internal/runner"
	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/GomerPiles/bivouac/internal/winrunner"
	"golang.org/x/sys/windows"
)

func sandboxSelected(backend string, saved *config.Config) (bool, error) {
	if backend != "" && backend != "sandbox" && backend != "hcs" {
		return false, errors.New("--windows must be sandbox or hcs")
	}
	if saved == nil {
		return backend != "hcs", nil
	}
	current := saved.Providers["windows"].WinSandbox != nil
	if backend != "" && current != (backend == "sandbox") {
		return false, errors.New("selected Windows backend differs from the saved setup. Rerun without --windows to resume")
	}
	return current, nil
}

func sandboxPreflight(ctx context.Context) []setup.Check {
	checks := setup.Preflight()
	// Never execute the per-user app alias under an administrator token.
	if windows.GetCurrentProcessToken().IsElevated() {
		return append(checks, setup.Check{Name: "Sandbox", Blocked: true, Detail: "check wsb.exe from a normal terminal"})
	}
	return append(checks, setup.SandboxCheck(sandboxAvailable(ctx)))
}

func sandboxAvailable(ctx context.Context) bool {
	client, err := resolveWSB()
	if err == nil {
		_, err = client.Version(ctx)
	}
	return err == nil
}

func (w wizard) trustSandbox() error {
	if _, err := fmt.Fprintln(w.out, "Windows Sandbox jobs can reach this PC and your LAN. Use only a trusted pool that excludes untrusted pull requests.\nFirst setup opens one offline Sandbox to test the Windows runner before saving credentials."); err != nil {
		return err
	}
	trust, err := w.confirm("trust-sandbox", "Do you trust every job that can reach these Windows runners?", false)
	if err != nil {
		return err
	}
	if !trust {
		return errors.New("declined Windows Sandbox. For isolated Windows guests use bivouac setup --windows hcs in a fresh home")
	}
	return nil
}

func (w wizard) sandboxWindow(saved *config.Config) (string, error) {
	if mode := w.flags["sandbox-window"]; mode != "" {
		return mode, nil
	}
	if saved != nil {
		return saved.Providers["windows"].WinSandbox.Window, nil
	}
	if w.on("non-interactive") || w.on("check-sandbox") {
		return config.DefaultSandboxWindow, nil
	}
	if _, err := fmt.Fprint(w.out, `Sandbox window
  1  Minimized   Restore from the taskbar to inspect a job.
  2  Hidden      Keep the window off the taskbar on a dedicated PC.
  3  Visible     Watch startup or troubleshoot a job.
Stay signed in for all three modes. Windows may briefly show the window.
`); err != nil {
		return "", err
	}
	for {
		v, err := w.ask("Window (1, 2 or 3, --sandbox-window)", config.DefaultSandboxWindow)
		if err != nil {
			return "", err
		}
		switch strings.ToLower(v) {
		case "1", "minimized":
			return "minimized", nil
		case "2", "hidden":
			return "hidden", nil
		case "3", "visible":
			return "visible", nil
		}
	}
}

func (w wizard) probeSandbox(ctx context.Context, l paths.Layout, win *config.WinSandbox, memoryGB int) error {
	lock, err := (control.Files{Dir: l.State}).Acquire()
	if err != nil {
		return fmt.Errorf("cannot reserve the shared slot for the Sandbox check: %w", err)
	}
	defer func() { _ = lock.Release() }()
	if err := idleForSetup(l); err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if win.MemoryGB != 0 {
		memoryGB = win.MemoryGB
	}
	dir, err := filepath.Abs(filepath.Join(l.VMs, "sandbox-check"))
	if err != nil {
		return err
	}
	warn, limit := win.KernelPoolPercents()
	if _, err = fmt.Fprintf(w.out, "Opening an offline Sandbox (window %s) to check the desktop, runner and encrypted handoff. No registration will be requested.\n", win.Window); err != nil {
		return err
	}
	if a, ok := sandboxBootstrap(win); ok {
		ctx = runner.WithArchive(ctx, a)
	}
	err = winsandbox.Probe(ctx, winsandbox.Options{
		Window: win.Window,
		Dir:    dir, Executable: exe, Trusted: true, GPU: true, MemoryMB: memoryGB * 1024,
		RunnerArchive: win.RunnerArchive, RunnerSHA256: win.RunnerSHA256,
		Limits:   winsandbox.Limits{WarnPercent: warn, LimitPercent: limit},
		ReadPool: winsandbox.ReadPool, Resolve: resolveWSB,
	})
	if err != nil {
		return fmt.Errorf("offline Sandbox check: %w", err)
	}
	_, _ = fmt.Fprintln(w.out, "Sandbox check passed, including hardware Direct3D 12. Guest and temporary inputs removed.")
	return nil
}

const (
	runnerVersion = "2.339.1"
	runnerFile    = "actions-runner-win-x64-" + runnerVersion + ".zip"
	runnerURL     = "https://github.com/actions/runner/releases/download/v" + runnerVersion + "/" + runnerFile
	runnerDigest  = "f9db00513c1fd98332b2a58c3a4ddc9598074e90f729f465c71a3057048ec54d"
	runnerBytes   = 74973562
)

func sandboxBootstrap(win *config.WinSandbox) (runner.Archive, bool) {
	if win == nil || win.RunnerSHA256 != runnerDigest {
		return runner.Archive{}, false
	}
	return runner.Archive{Path: win.RunnerArchive, Version: runnerVersion, SHA256: runnerDigest, Size: runnerBytes}, true
}

func (w wizard) sandboxRunner(ctx context.Context, l paths.Layout, saved *config.Config) (*config.WinSandbox, error) {
	path, err := filepath.Abs(filepath.Join(l.BaselineInputs, runnerFile))
	if err != nil {
		return nil, err
	}
	cfg := &config.WinSandbox{Trusted: true, RunnerArchive: path, RunnerSHA256: runnerDigest}
	if saved != nil {
		existing := *saved.Providers["windows"].WinSandbox
		cfg = &existing
	}
	cfg.Window, err = w.sandboxWindow(saved)
	if err != nil {
		return nil, err
	}
	if _, err = os.Lstat(cfg.RunnerArchive); err == nil {
		if err = winrunner.VerifyArchive(cfg.RunnerArchive, cfg.RunnerSHA256); err != nil {
			return nil, errors.New("saved runner ZIP does not match its SHA-256. Restore the pinned archive before retrying")
		}
		_, _ = fmt.Fprintln(w.out, "Verified the existing Windows runner ZIP.")
		return cfg, nil
	}
	if !errors.Is(err, os.ErrNotExist) || cfg.RunnerArchive != path || cfg.RunnerSHA256 != runnerDigest {
		return nil, errors.New("restore the saved Windows runner ZIP before retrying setup")
	}
	download, err := w.confirm("download-runner", "Download and verify GitHub Actions runner "+runnerVersion+" from github.com (75 MB)?", true)
	if err != nil {
		return nil, err
	}
	if !download {
		return nil, fmt.Errorf("use --download-runner or place %s in the baseline-inputs directory of the local bivouac home", runnerFile)
	}
	client := &http.Client{Timeout: 10 * time.Minute, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) > 5 || req.URL.Scheme != "https" || req.URL.User != nil ||
			(req.URL.Host != "github.com" && req.URL.Host != "release-assets.githubusercontent.com") {
			return errors.New("unexpected release redirect")
		}
		return nil
	}}
	if err = downloadRunner(ctx, client, path, runnerBytes, runnerDigest); err != nil {
		return nil, err
	}
	return cfg, nil
}

func downloadRunner(ctx context.Context, client *http.Client, path string, size int64, pin string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, runnerURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		// Release redirects can carry signed URLs.
		return errors.New("failed to download Windows runner. Check GitHub connectivity and retry")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download of Windows runner returned HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, size+1))
	if err != nil || int64(len(data)) != size || fmt.Sprintf("%x", sha256.Sum256(data)) != pin {
		return errors.New("downloaded Windows runner failed size or SHA-256 verification")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	return publishNew(path, data)
}
