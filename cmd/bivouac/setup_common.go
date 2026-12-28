//go:build (windows && amd64) || (darwin && arm64)

package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/github"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/secret"
	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/golang-jwt/jwt/v4"
)

// Only supplied flags are recorded. Omission prompts in the wizard, while
// --flag=false explicitly declines even when the interactive default is yes.
type wizard struct {
	in         *bufio.Scanner
	out        io.Writer
	flags      map[string]string
	poolDigest string //nolint:unused // Used by Windows setup when pinning Linux ZIP digests.
}

func (w wizard) on(name string) bool { return w.flags[name] == "true" }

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

func (w wizard) value(name, prompt, fallback string) (string, error) {
	if v := w.flags[name]; v != "" {
		return v, nil
	}
	if w.on("non-interactive") {
		if fallback != "" {
			return fallback, nil
		}
		return "", fmt.Errorf("supply --%s for non-interactive setup", name)
	}
	return w.ask(prompt+" (--"+name+")", fallback)
}

func (w wizard) confirm(name, prompt string, defaultYes bool) (bool, error) {
	if _, set := w.flags[name]; set || w.on("non-interactive") {
		return w.on(name), nil
	}
	choices := "y/N"
	if defaultYes {
		choices = "Y/n"
	}
	for {
		if _, err := fmt.Fprintf(w.out, "%s [%s]> ", prompt, choices); err != nil {
			return false, err
		}
		if w.in == nil || !w.in.Scan() {
			if w.in != nil && w.in.Err() != nil {
				return false, errors.New("cannot read setup answer")
			}
			return false, nil
		}
		switch strings.ToLower(strings.TrimSpace(w.in.Text())) {
		case "":
			return defaultYes, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
		if _, err := fmt.Fprintln(w.out, "Enter yes or no."); err != nil {
			return false, err
		}
	}
}

func showChecks(out io.Writer, checks []setup.Check) bool {
	blocked := false
	for _, check := range checks {
		status := "    "
		if check.Blocked {
			status = "FIX "
			blocked = true
		}
		_, _ = fmt.Fprintf(out, "%s%-26s %s\n", status, check.Name, check.Detail)
	}
	return blocked
}

func readSetupFile(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	stat, err := f.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > limit {
		return nil, errors.New("expected a bounded regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("cannot read setup input")
	}
	return b, nil
}

// Link publishes a complete file without replacing a concurrent install.
func publishNew(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".bivouac-setup-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	if err = os.Link(f.Name(), path); errors.Is(err, os.ErrExist) {
		return errors.New("destination already exists. No file was replaced")
	}
	return err
}

func freshHome(l paths.Layout) error {
	pathsToCheck := []string{l.Config}
	if runtime.GOOS == "windows" {
		pathsToCheck = append(pathsToCheck, filepath.Join(l.VMs, "linux"))
	}
	for _, path := range pathsToCheck {
		if _, err := os.Lstat(path); err == nil {
			return errors.New("existing configuration or guest storage found. Run bivouac doctor to inspect this installation")
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	entries, err := os.ReadDir(l.State)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, entry := range entries {
		switch entry.Name() {
		case "daemon.lock", "command.lock", "force.lock":
			if entry.Type().IsRegular() {
				continue
			}
		}
		return errors.New("existing controller state found. Setup requires a fresh home")
	}
	return nil
}

func setupReceipt(l paths.Layout) string { return filepath.Join(l.State, "setup.sha256") }

func writeSetupReceipt(l paths.Layout, data []byte) error {
	return publishNew(setupReceipt(l), fmt.Appendf(nil, "%x\n", sha256.Sum256(data)))
}

// Resume only a wizard save that still matches byte for byte. Pool settings
// alone cannot identify changes to local paths, sizing or credential names.
func resumeSetup(l paths.Layout, pool *setup.Pool) (*config.Config, error) {
	receipt, err := readSetupFile(setupReceipt(l), sha256.Size*2+1)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("cannot read setup receipt. Inspect this installation with bivouac doctor")
	}
	data, err := readSetupFile(l.Config, 1<<20)
	if err != nil || string(receipt) != fmt.Sprintf("%x\n", sha256.Sum256(data)) {
		return nil, errors.New("saved setup configuration is missing or changed. Inspect this installation with bivouac doctor")
	}
	c, err := config.Parse(data)
	if err != nil || len(c.Providers) == 0 {
		return nil, errors.New("saved setup configuration is invalid. Run bivouac config validate")
	}
	saved, err := setup.PoolFromConfig(c)
	if err != nil {
		return nil, err
	}
	if pool != nil && !resumePoolMatches(saved, *pool) {
		return nil, errors.New("the supplied pool differs from the saved setup. Check the pool file and BIVOUAC_HOME")
	}
	files := control.Files{Dir: l.State}
	mode, err := files.ReadMode()
	if err != nil || mode != control.ModeOff || files.Alive() {
		return nil, errors.New("setup can resume only with CI off and the manager stopped")
	}
	return c, nil
}

func resumePoolMatches(saved, supplied setup.Pool) bool {
	if saved.URL != supplied.URL || saved.AppClientID != supplied.AppClientID || saved.AppInstallationID != supplied.AppInstallationID || saved.RunnerGroup != supplied.RunnerGroup {
		return false
	}
	if len(saved.WindowsLabels) > 0 && !reflect.DeepEqual(saved.WindowsLabels, supplied.WindowsLabels) {
		return false
	}
	if len(saved.LinuxLabels) > 0 && !reflect.DeepEqual(saved.LinuxLabels, supplied.LinuxLabels) {
		return false
	}
	if len(saved.MacOSLabels) > 0 && !reflect.DeepEqual(saved.MacOSLabels, supplied.MacOSLabels) {
		return false
	}
	if len(saved.LinuxARM64Labels) > 0 && !reflect.DeepEqual(saved.LinuxARM64Labels, supplied.LinuxARM64Labels) {
		return false
	}
	return true
}

func (w wizard) finishWithStore(ctx context.Context, l paths.Layout, data []byte, store secret.Store, storeName string, maxKeyBytes int64) error {
	c, err := config.Parse(data)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(w.out, "Setup will save a new configuration and store the GitHub App key in %s. CI will stay off.\n", storeName); err != nil {
		return err
	}
	confirm, err := w.confirm("save", "Save these settings and the App credential?", false)
	if err != nil {
		return err
	}
	if !confirm {
		return errors.New("setup cancelled before saving")
	}
	path, err := w.value("app-key-file", "GitHub App PEM file path (do not paste the key)", "")
	if err != nil {
		return err
	}
	key, err := readSetupFile(path, maxKeyBytes)
	if err != nil {
		return fmt.Errorf("cannot read the GitHub App key file (%s accepts up to %d bytes)", storeName, maxKeyBytes)
	}
	defer clear(key)
	if _, err = jwt.ParseRSAPrivateKeyFromPEM(key); err != nil {
		return errors.New("expected a GitHub App RSA private key in PEM format")
	}
	return saveSetup(ctx, l, data, c.GitHub.PrivateKeySecret, key, store)
}

func saveSetup(ctx context.Context, l paths.Layout, data []byte, name string, key []byte, store secret.Store) error {
	if err := freshHome(l); err != nil {
		return err
	}
	if err := l.Ensure(); err != nil {
		return err
	}
	lock, err := (control.Files{Dir: l.State}).Acquire()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	if err = freshHome(l); err != nil {
		return err
	}
	if _, err = store.Get(ctx, name); !errors.Is(err, secret.ErrNotFound) {
		return errors.New("cannot confirm a new credential store entry (ensure credential store is unlocked). No settings saved")
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = store.Set(ctx, name, key); err != nil {
		return err
	}
	if err = publishNew(l.Config, data); err != nil {
		return errors.Join(err, store.Delete(context.WithoutCancel(ctx), name))
	}
	if err = writeSetupReceipt(l, data); err != nil {
		return errors.New("settings saved but setup cannot resume. Run bivouac doctor before enrollment")
	}
	return nil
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

func (w wizard) enroll(ctx context.Context, c *config.Config, connect func() (github.ScaleSets, error)) (bool, error) {
	enroll, err := w.confirm("enroll", fmt.Sprintf("Join %s in group %q? This creates or verifies scale set(s) on GitHub. CI stays off until enabled.", c.GitHub.URL, c.GitHub.RunnerGroup), false)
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
	_, _ = fmt.Fprintf(w.out, "Verified %d scale set(s) on GitHub.\n", len(c.Providers))
	return true, nil
}

func (w wizard) startup(ctx context.Context, install, start func(context.Context) error) error {
	_, _ = fmt.Fprintln(w.out, "Day-2 controls: bivouac start, bivouac status, bivouac restart, bivouac shutdown (add --force to cancel active jobs).")
	installLogin, err := w.confirm("start-at-login", "Start the manager at sign-in? Choose yes for a dedicated runner host, no for manual runs.", false)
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

func readPool(path string) (setup.Pool, error) {
	data, err := readSetupFile(path, 256<<10)
	if err != nil {
		return setup.Pool{}, errors.New("cannot read pool file")
	}
	return setup.DecodePool(data)
}

func describePool(out io.Writer, p setup.Pool) error {
	var parts []string
	if len(p.WindowsLabels) > 0 {
		parts = append(parts, fmt.Sprintf("%d Windows labels", len(p.WindowsLabels)))
	}
	if len(p.LinuxLabels) > 0 {
		parts = append(parts, fmt.Sprintf("%d Linux x64 labels", len(p.LinuxLabels)))
	}
	if len(p.MacOSLabels) > 0 {
		parts = append(parts, fmt.Sprintf("%d macOS labels", len(p.MacOSLabels)))
	}
	if len(p.LinuxARM64Labels) > 0 {
		parts = append(parts, fmt.Sprintf("%d Linux ARM64 labels", len(p.LinuxARM64Labels)))
	}
	_, err := fmt.Fprintf(out, "GitHub         %s\nRunner group   %s\nRouting        %s\n", p.URL, p.RunnerGroup, strings.Join(parts, ", "))
	return err
}

func exportPoolFile(layout paths.Layout, export string, out io.Writer) error {
	c, err := config.Load(layout.Config)
	if err != nil {
		return errors.New("cannot load the source config. Check BIVOUAC_HOME and run bivouac config validate")
	}
	pool, err := setup.PoolFromConfig(c)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(export); !errors.Is(err, os.ErrNotExist) {
		return errors.New("choose a new pool file destination")
	}
	if dir, err := os.Stat(filepath.Dir(export)); err != nil || !dir.IsDir() {
		return errors.New("choose an existing directory for the pool file")
	}
	data, err := pool.Encode()
	if err != nil {
		return err
	}
	if err := publishNew(export, data); err != nil {
		return err
	}
	_, err = fmt.Fprintln(out, "Pool settings exported without credentials. Share this file with Windows or macOS hosts joining the same pool.")
	return err
}

func parseLabelCSV(raw string) []string {
	var out []string
	for part := range strings.SplitSeq(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// promptNewPool interactively creates a pool configuration for the first host
// so operators do not need to hand-author pool.toml before running setup.
func (w wizard) promptNewPool(wantWindows, wantLinuxX64, wantMacOS, wantLinuxARM64 bool) (setup.Pool, error) {
	_, _ = fmt.Fprintln(w.out, "\nConfigure GitHub App connection (App needs \"Self-hosted runners: Read and write\"):")
	url, err := w.ask("GitHub organization or repository URL (https://github.com/<org>)", "")
	if err != nil {
		return setup.Pool{}, err
	}
	clientID, err := w.ask("GitHub App Client ID", "")
	if err != nil {
		return setup.Pool{}, err
	}
	instStr, err := w.ask("GitHub App Installation ID (numeric)", "")
	if err != nil {
		return setup.Pool{}, err
	}
	instID, err := strconv.ParseInt(strings.TrimSpace(instStr), 10, 64)
	if err != nil || instID <= 0 {
		return setup.Pool{}, errors.New("installation ID must be a positive integer")
	}
	group, err := w.ask("Runner group", "Default")
	if err != nil {
		return setup.Pool{}, err
	}
	p := setup.Pool{
		URL:               strings.TrimRight(url, "/"),
		AppClientID:       clientID,
		AppInstallationID: instID,
		RunnerGroup:       group,
	}
	if wantWindows {
		raw, err := w.ask("Windows routing labels (comma-separated)", strings.Join(setup.DefaultWindowsLabels(), ","))
		if err != nil {
			return setup.Pool{}, err
		}
		p.WindowsLabels = parseLabelCSV(raw)
	}
	if wantLinuxX64 {
		raw, err := w.ask("Linux x64 routing labels (comma-separated)", strings.Join(setup.DefaultLinuxLabels(), ","))
		if err != nil {
			return setup.Pool{}, err
		}
		p.LinuxLabels = parseLabelCSV(raw)
	}
	if wantMacOS {
		if raw := w.flags["macos-labels"]; raw != "" {
			p.MacOSLabels = parseLabelCSV(raw)
		} else {
			raw, err := w.ask("macOS routing labels (comma-separated)", strings.Join(setup.DefaultMacOSLabels(), ","))
			if err != nil {
				return setup.Pool{}, err
			}
			p.MacOSLabels = parseLabelCSV(raw)
		}
	}
	if wantLinuxARM64 {
		if raw := w.flags["linux-labels"]; raw != "" {
			p.LinuxARM64Labels = parseLabelCSV(raw)
		} else {
			raw, err := w.ask("Linux ARM64 routing labels (comma-separated)", strings.Join(setup.DefaultLinuxARM64Labels(), ","))
			if err != nil {
				return setup.Pool{}, err
			}
			p.LinuxARM64Labels = parseLabelCSV(raw)
		}
	}
	if err := p.Validate(); err != nil {
		return setup.Pool{}, err
	}
	return p, nil
}
