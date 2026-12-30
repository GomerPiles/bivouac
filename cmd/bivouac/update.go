package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/guestagent"
	"github.com/GomerPiles/bivouac/internal/selfupdate"
	"github.com/GomerPiles/bivouac/internal/vzrecipe"
)

const updateHelp = `usage: bivouac update <command> [flags]

  status     show installed version, last check result, and rollback availability (offline)
  check      fetch and verify the latest signed bivouac release metadata
  apply      verify, drain active jobs, swap binaries atomically, and restart
  rollback   drain active jobs and restore the previously installed binaries (offline)

Flags for check/apply:
  --version vX.Y.Z    target a specific release tag instead of latest
Flags for apply:
  --allow-breaking    allow upgrades that change guest, recipe, HCS or external Crosvm contracts
  --force             reinstall even if the target version matches the installed version
  --no-restart        do not restart the daemon after applying
Flags for rollback:
  --no-restart        do not restart the daemon after rolling back
`

func (e env) selfUpdateStore() selfupdate.Store {
	return selfupdate.Store{Dir: filepath.Join(e.layout.State, "selfupdate")}
}

func (e env) checkNoPendingUpdate() error {
	if e.layout.State == "" {
		return nil
	}
	tx, err := e.selfUpdateStore().PendingTransaction()
	if err != nil {
		return fmt.Errorf("cannot verify self-update recovery state: %w", err)
	}
	if tx != nil {
		return fmt.Errorf("an interrupted bivouac %s to %s is pending recovery; run `bivouac update rollback` first", tx.Operation, tx.TargetVersion)
	}
	return nil
}

func printUpdateHint(out io.Writer, store selfupdate.Store) {
	st, err := store.Read()
	if err != nil || st.AvailableVersion == "" {
		return
	}
	cur := version()
	if cmp, err := selfupdate.CompareVersion(cur, st.AvailableVersion); err == nil && cmp >= 0 {
		return
	}
	compat := "compatible"
	if !st.Compatibility.Compatible {
		compat = "requires image/contract cutover"
	}
	_, _ = fmt.Fprintf(out, "bivouac update: %s available (%s; run `bivouac update status`)\n", st.AvailableVersion, compat)
}

func (e env) updateCmd(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		_, err := io.WriteString(out, updateHelp)
		return err
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("update "+sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	targetVer := fs.String("version", "", "target release version")
	allowBreaking := fs.Bool("allow-breaking", false, "allow breaking contract upgrades")
	force := fs.Bool("force", false, "reinstall current version")
	noRestart := fs.Bool("no-restart", false, "do not restart daemon after swap")
	if err := fs.Parse(rest); err != nil || fs.NArg() != 0 {
		return fmt.Errorf("invalid update flags; see `bivouac update --help`")
	}

	switch sub {
	case "status":
		if *targetVer != "" || *allowBreaking || *force || *noRestart {
			return fmt.Errorf("update status takes no flags")
		}
		return e.updateStatus(out)
	case "check":
		if *allowBreaking || *force || *noRestart {
			return fmt.Errorf("update check accepts only --version")
		}
		return e.updateCheck(ctx, *targetVer, out)
	case "apply":
		return e.updateApply(ctx, *targetVer, *allowBreaking, *force, *noRestart, out)
	case "rollback":
		if *targetVer != "" || *allowBreaking || *force {
			return fmt.Errorf("update rollback accepts only --no-restart")
		}
		return e.updateRollback(ctx, *noRestart, out)
	default:
		return fmt.Errorf("unknown update command %q; see `bivouac update --help`", sub)
	}
}

// loadOptionalConfig loads config.toml if present, returning an error if the
// file exists but is unreadable or invalid so provider/update overrides are
// never silently dropped.
func (e env) loadOptionalConfig() (*config.Config, error) {
	if e.layout.Config == "" {
		return nil, nil
	}
	if _, err := os.Lstat(e.layout.Config); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, fmt.Errorf("inspect config %s: %w", e.layout.Config, err)
	}
	return e.loadConfig("")
}

func (e env) buildHostEnv(installDir string) (selfupdate.HostEnv, error) {
	if installDir == "" {
		if exe, err := os.Executable(); err == nil {
			if resolved, rErr := filepath.EvalSymlinks(exe); rErr == nil {
				exe = resolved
			}
			installDir = filepath.Dir(exe)
		}
	}
	recipe := vzrecipe.Registry()[0]
	host := selfupdate.HostEnv{
		Platform:          runtime.GOOS + "/" + runtime.GOARCH,
		Version:           version(),
		GuestAgentVersion: guestagent.Version,
		WindowsContract:   guestagent.WindowsContract,
		VZLinuxRecipe:     recipe.Name,
		VZLinuxSourceSHA:  recipe.Source.SHA256,
		VZLinuxRunnerSHA:  recipe.Runner.SHA256,
		VMHostInstalled:   vmhostServiceInstalled(),
	}
	cfg, err := e.loadOptionalConfig()
	if err != nil {
		return selfupdate.HostEnv{}, fmt.Errorf("cannot inspect configured providers: %w", err)
	}
	if cfg != nil {
		for _, p := range cfg.Providers {
			switch p.Type {
			case "vz":
				if p.ImageOS() == "linux" {
					host.HasLinuxVZ = true
				} else {
					host.HasMacOSVZ = true
				}
			case "hcs":
				host.HasHCS = true
			case "crosvm":
				if v := p.Crosvm; v != nil {
					host.ManagedCrosvm = host.ManagedCrosvm || v.ManagedRuntime
					host.ExternalCrosvm = host.ExternalCrosvm || !v.ManagedRuntime
					host.ManagedHelper = host.ManagedHelper || v.ManagedHelper
					host.CrosvmUsesBundledHelper = host.CrosvmUsesBundledHelper || usesBundledCrosvmHelper(v.Helper, installDir)
				}
			}
		}
	}
	return host, nil
}

func usesBundledCrosvmHelper(helperPath, installDir string) bool {
	if helperPath == "" || installDir == "" {
		return false
	}
	norm := func(p string) string {
		// Normalize both slash styles so tests on Unix and live runs on Windows agree.
		p = strings.ReplaceAll(strings.TrimSpace(p), `\`, `/`)
		p = strings.TrimRight(p, "/")
		return strings.ToLower(p)
	}
	return norm(helperPath) == norm(installDir)+"/bivouac-linux-amd64"
}

func (e env) updateSource() (selfupdate.Source, error) {
	repo := selfupdate.DefaultRepo
	pubRaw := selfupdate.DefaultPublicKey
	cfg, err := e.loadOptionalConfig()
	if err != nil {
		return selfupdate.Source{}, fmt.Errorf("cannot read update settings from config: %w", err)
	}
	if cfg != nil {
		if cfg.Update.Repo != "" {
			repo = cfg.Update.Repo
		}
		if cfg.Update.PublicKey != "" {
			pubRaw = cfg.Update.PublicKey
		}
	}
	pub, err := selfupdate.ParsePublicKey(pubRaw)
	if err != nil {
		return selfupdate.Source{}, fmt.Errorf("%w (configure [update].public_key or use an official signed release build)", err)
	}
	return selfupdate.Source{Repo: repo, PublicKey: pub}, nil
}

func (e env) updateStatus(out io.Writer) error {
	st, err := e.selfUpdateStore().Read()
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "version:          %s (%s/%s)\n", version(), runtime.GOOS, runtime.GOARCH)
	_, _ = fmt.Fprintf(out, "contracts:        guest_agent=%d windows_contract=%d\n", guestagent.Version, guestagent.WindowsContract)
	if runtime.GOOS == "windows" {
		_, _ = fmt.Fprintf(out, "Crosvm contract:  %d\n", selfupdate.CrosvmContract)
	}
	if st.CheckedAt.IsZero() {
		_, _ = fmt.Fprintln(out, "last check:       never (run `bivouac update check`)")
	} else {
		_, _ = fmt.Fprintf(out, "last check:       %s\n", st.CheckedAt.UTC().Format(time.RFC3339))
	}
	if st.CheckError != "" {
		_, _ = fmt.Fprintf(out, "check error:      %s\n", st.CheckError)
	}
	if st.AvailableVersion != "" {
		compat := "compatible"
		if !st.Compatibility.Compatible {
			compat = "breaking"
		}
		_, _ = fmt.Fprintf(out, "latest release:   %s (%s)\n", st.AvailableVersion, compat)
		for _, b := range st.Compatibility.Breaking {
			_, _ = fmt.Fprintf(out, "  breaking:       %s\n", b)
		}
		for _, n := range st.Compatibility.Notices {
			_, _ = fmt.Fprintf(out, "  notice:         %s\n", n)
		}
	}
	if st.PendingTx != nil {
		_, _ = fmt.Fprintf(out, "pending recovery: interrupted %s to %s (run `bivouac update rollback`)\n", st.PendingTx.Operation, st.PendingTx.TargetVersion)
	}
	if st.Backup != nil {
		_, _ = fmt.Fprintf(out, "rollback backup:  %s (saved %s in %s)\n", st.Backup.Version, st.Backup.SavedAt.UTC().Format(time.RFC3339), st.Backup.InstallDir)
	} else {
		_, _ = fmt.Fprintln(out, "rollback backup:  none")
	}
	return nil
}

func (e env) updateCheck(ctx context.Context, targetVer string, out io.Writer) error {
	src, err := e.updateSource()
	if err != nil {
		return err
	}
	return e.runUpdateCheck(ctx, src, targetVer, out)
}

func (e env) runUpdateCheck(ctx context.Context, src selfupdate.Source, targetVer string, out io.Writer) error {
	host, err := e.buildHostEnv("")
	if err != nil {
		return err
	}
	store := e.selfUpdateStore()
	manifest, err := src.Resolve(ctx, targetVer)
	if err != nil {
		_ = store.SaveCheck(selfupdate.CheckStatus{
			CheckedAt:      time.Now().UTC(),
			CurrentVersion: host.Version,
			CheckError:     err.Error(),
		})
		return err
	}
	compat := selfupdate.CheckCompatibility(manifest, host)
	if err := store.SaveCheck(selfupdate.CheckStatus{
		CheckedAt:        time.Now().UTC(),
		CurrentVersion:   host.Version,
		AvailableVersion: manifest.Version,
		Compatibility:    compat,
	}); err != nil {
		return err
	}
	return e.updateStatus(out)
}

func (e env) updateApply(ctx context.Context, targetVer string, allowBreaking, force, noRestart bool, out io.Writer) error {
	src, err := e.updateSource()
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	return e.runUpdateApply(ctx, src, filepath.Dir(exe), targetVer, allowBreaking, force, noRestart, out)
}

func (e env) runUpdateApply(ctx context.Context, src selfupdate.Source, installDir, targetVer string, allowBreaking, force, noRestart bool, out io.Writer) error {
	if err := e.checkNoPendingUpdate(); err != nil {
		return err
	}
	host, err := e.buildHostEnv(installDir)
	if err != nil {
		return err
	}
	manifest, err := src.Resolve(ctx, targetVer)
	if err != nil {
		return err
	}
	if cmp, cmpErr := selfupdate.CompareVersion(host.Version, manifest.Version); cmpErr == nil {
		if cmp == 0 && !force {
			_, _ = fmt.Fprintf(out, "bivouac is already at %s (pass --force to reinstall)\n", manifest.Version)
			return nil
		}
		if cmp > 0 && targetVer == "" {
			return fmt.Errorf("latest release %s is older than installed %s; pass --version %s to downgrade explicitly", manifest.Version, host.Version, manifest.Version)
		}
	}
	compat := selfupdate.CheckCompatibility(manifest, host)
	if !compat.Compatible && !allowBreaking {
		return fmt.Errorf("release %s has breaking contract changes (%s); re-run with --allow-breaking after preparing images",
			manifest.Version, strings.Join(compat.Breaking, "; "))
	}
	asset, ok := manifest.Assets[host.Platform]
	if !ok {
		return fmt.Errorf("release %s has no asset for %s", manifest.Version, host.Platform)
	}

	// Stage and verify the full bundle before touching the running daemon.
	stageRoot, err := os.MkdirTemp("", "bivouac-update-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stageRoot) }()
	archivePath := filepath.Join(stageRoot, asset.Name)
	f, err := os.OpenFile(archivePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	dlErr := src.Download(ctx, asset, f)
	if err := errors.Join(dlErr, f.Sync(), f.Close()); err != nil {
		return err
	}
	staged, err := selfupdate.ExtractAndVerify(archivePath, filepath.Join(stageRoot, "extracted"), host.Platform, manifest.Version, asset)
	if err != nil {
		return err
	}
	if err := verifyStagedBundle(ctx, staged, manifest.Version); err != nil {
		return err
	}

	files := bundleInstallFiles(host.Platform)
	store := e.selfUpdateStore()
	if err := e.prepareReleaseRuntime(ctx, host, asset, staged.Dir, installDir, &store); err != nil {
		return fmt.Errorf("prepare Windows runtime: %w", err)
	}
	// Breaking contract cutovers leave the daemon stopped (ModeOff) so
	// admissions stay paused until vmhost/images are updated and `bivouac on` runs.
	restartAfter := !noRestart && compat.Compatible
	return e.withStoppedDaemon(ctx, restartAfter, e.updateLaunch(installDir), func() (bool, error) {
		backup, err := store.SwapFiles(host.Version, manifest.Version, staged.Dir, installDir, files)
		if err != nil {
			tx, readErr := store.PendingTransaction()
			return readErr == nil && tx == nil, errors.Join(err, readErr)
		}
		installedBin := filepath.Join(installDir, files[0])
		err = checkBinaryRuns(ctx, installedBin, manifest.Version)
		if err == nil {
			err = e.checkInstalledTools(ctx, host, installDir, asset)
		}
		if err != nil {
			_, _ = fmt.Fprintf(out, "New binary failed verification (%v); rolling back to %s...\n", err, backup.Version)
			if _, rbErr := store.Rollback(); rbErr != nil {
				return false, fmt.Errorf("installed binary failed (%w) and rollback failed (%w)", err, rbErr)
			}
			return true, fmt.Errorf("update rolled back: new binary failed verification: %w", err)
		}
		_ = store.SaveCheck(selfupdate.CheckStatus{
			CheckedAt:        time.Now().UTC(),
			CurrentVersion:   manifest.Version,
			AvailableVersion: manifest.Version,
			Compatibility:    compat,
		})
		_, _ = fmt.Fprintf(out, "Updated bivouac %s -> %s in %s\n", host.Version, manifest.Version, installDir)
		for _, n := range compat.Notices {
			_, _ = fmt.Fprintf(out, "notice: %s\n", n)
		}
		if !compat.Compatible {
			_, _ = fmt.Fprintln(out, "Breaking update installed. Mode is off. Complete the cutover before running `bivouac on`.")
		}
		return false, nil
	})
}

func (e env) updateRollback(ctx context.Context, noRestart bool, out io.Writer) error {
	store := e.selfUpdateStore()
	// Verify backup integrity BEFORE stopping a working daemon.
	backup, err := store.VerifyBackup()
	if err != nil {
		return err
	}
	if err := e.verifyRollbackRuntime(ctx, backup); err != nil {
		return fmt.Errorf("cannot verify previous runtime: %w", err)
	}
	return e.withStoppedDaemon(ctx, !noRestart, e.updateLaunch(backup.InstallDir), func() (bool, error) {
		rec, err := store.Rollback()
		if err != nil {
			return false, err
		}
		_, _ = fmt.Fprintf(out, "Rolled back bivouac to %s in %s\n", rec.Version, rec.InstallDir)
		return false, nil
	})
}

func bundleInstallFiles(platform string) []string {
	if platform == "windows/amd64" {
		return []string{"bivouac.exe", "bivouac-vmhost.exe", "bivouac-linux-amd64", "THIRD-PARTY-NOTICES.txt"}
	}
	return []string{"bivouac", "bivouac-linux-arm64"}
}

func checkBinaryRuns(ctx context.Context, bin, wantVersion string) error {
	checkCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(checkCtx, bin, "version")
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return verifyBinaryVersionOutput(string(out), wantVersion)
}

func verifyBinaryVersionOutput(output, wantVersion string) error {
	fields := strings.Fields(strings.TrimSpace(output))
	if len(fields) < 2 || fields[0] != "bivouac" {
		return fmt.Errorf("unexpected `bivouac version` output %q", strings.TrimSpace(output))
	}
	if wantVersion == "" {
		return nil
	}
	if selfupdate.Tag(fields[1]) != selfupdate.Tag(wantVersion) {
		return fmt.Errorf("binary reports version %s, expected %s", fields[1], selfupdate.Tag(wantVersion))
	}
	return nil
}
