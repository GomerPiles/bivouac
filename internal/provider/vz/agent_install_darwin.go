//go:build darwin

package vz

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

// GuestAgentPlist is the canonical Aqua LaunchAgent plist for macOS baselines.
// Kept identical to tools/macos/dev.bivouac.guest-agent.plist.
const GuestAgentPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<!-- bivouac guest agent for macOS baselines. Install the darwin/arm64 bivouac
     binary at /usr/local/bin/bivouac and this file in /Library/LaunchAgents
     (root:wheel, 0644). It runs in the auto-login user's Aqua session only. -->
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>dev.bivouac.guest-agent</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/local/bin/bivouac</string>
		<string>guest-agent</string>
	</array>
	<key>LimitLoadToSessionType</key>
	<string>Aqua</string>
	<!-- Avoid launchd's default low-priority I/O throttling during boot and
	     keep the runner and its children responsive in the Aqua session. -->
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/bin:/usr/bin:/usr/sbin:/usr/local/bin:/opt/homebrew/bin</string>
	</dict>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<!-- The runner is backgrounded from an agent command; an agent restart
	     must not take it down with the job's process group. -->
	<key>AbandonProcessGroup</key>
	<true/>
</dict>
</plist>`

type guestAgentInstall struct {
	sourceBinary string
	destBinary   string
	destPlist    string
	runnerDir    string
	runnerUser   string
	chownRoot    bool
}

// InstallGuestAgent installs the bivouac guest agent binary, its Aqua
// LaunchAgent plist, and a writable runner directory inside a macOS baseline VM.
func InstallGuestAgent(ctx context.Context, runnerDir string, out io.Writer) error {
	if os.Geteuid() != 0 {
		return errors.New("run with sudo inside the macOS baseline VM: sudo bivouac guest macos install-agent")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	runnerUser := os.Getenv("SUDO_USER")
	if runnerDir == "" {
		if runnerUser == "" || runnerUser == "root" {
			return errors.New("specify the runner directory (for example /Users/admin/actions-runner) or run via sudo from the auto-login user")
		}
		u, err := user.Lookup(runnerUser)
		if err != nil {
			return fmt.Errorf("look up guest user %q: %w", runnerUser, err)
		}
		runnerDir = filepath.Join(u.HomeDir, "actions-runner")
	}
	if !filepath.IsAbs(runnerDir) {
		return errors.New("runner directory must be an absolute path")
	}
	cfg := guestAgentInstall{
		sourceBinary: exe,
		destBinary:   "/usr/local/bin/bivouac",
		destPlist:    "/Library/LaunchAgents/dev.bivouac.guest-agent.plist",
		runnerDir:    filepath.Clean(runnerDir),
		runnerUser:   runnerUser,
		chownRoot:    true,
	}
	if err := applyGuestAgentInstall(cfg, out); err != nil {
		return err
	}
	reportGuestReadiness(ctx, runnerUser, out)
	return nil
}

func applyGuestAgentInstall(cfg guestAgentInstall, out io.Writer) error {
	// #nosec G301 -- /usr/local/bin, /Library/LaunchAgents, and runnerDir require 0755 for Aqua/cross-UID execution.
	if err := os.MkdirAll(filepath.Dir(cfg.destBinary), 0o755); err != nil {
		return err
	}
	// #nosec G301 -- /Library/LaunchAgents must be readable by launchd.
	if err := os.MkdirAll(filepath.Dir(cfg.destPlist), 0o755); err != nil {
		return err
	}
	// Replace via temp file + rename so an active binary is never overwritten in place.
	if err := copyAtomicFile(cfg.sourceBinary, cfg.destBinary, 0o755, cfg.chownRoot); err != nil {
		return fmt.Errorf("install guest binary: %w", err)
	}
	if err := writeAtomicFile(cfg.destPlist, []byte(GuestAgentPlist+"\n"), 0o644, cfg.chownRoot); err != nil {
		return fmt.Errorf("install guest LaunchAgent plist: %w", err)
	}
	// #nosec G301 -- runnerDir needs 0755 so cross-UID helpers can traverse bivouac-runtime/_work.
	if err := os.MkdirAll(cfg.runnerDir, 0o755); err != nil {
		return fmt.Errorf("create runner directory: %w", err)
	}
	if cfg.chownRoot && cfg.runnerUser != "" && cfg.runnerUser != "root" {
		if u, err := user.Lookup(cfg.runnerUser); err == nil {
			uid, e1 := strconv.Atoi(u.Uid)
			gid, e2 := strconv.Atoi(u.Gid)
			if e1 == nil && e2 == nil {
				_ = os.Chown(cfg.runnerDir, uid, gid)
			}
		}
	}
	_, err := fmt.Fprintf(out, "installed guest agent binary: %s\ninstalled Aqua LaunchAgent:  %s\nprepared runner directory:   %s\n", cfg.destBinary, cfg.destPlist, cfg.runnerDir)
	return err
}

func copyAtomicFile(src, dst string, mode os.FileMode, chownRoot bool) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".bivouac-install-*")
	if err != nil {
		return err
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
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if chownRoot {
		if err := tmp.Chown(0, 0); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func writeAtomicFile(dst string, data []byte, mode os.FileMode, chownRoot bool) error {
	tmp, err := os.CreateTemp(filepath.Dir(dst), ".bivouac-install-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if chownRoot {
		if err := tmp.Chown(0, 0); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := errors.Join(tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func reportGuestReadiness(ctx context.Context, runnerUser string, out io.Writer) {
	if outAuto, err := exec.CommandContext(ctx, "/usr/bin/defaults", "read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser").Output(); err == nil && strings.TrimSpace(string(outAuto)) != "" {
		_, _ = fmt.Fprintf(out, "auto-login user:             %s\n", strings.TrimSpace(string(outAuto)))
	} else {
		_, _ = fmt.Fprintln(out, "auto-login user:             not set (enable Automatic Login in System Settings > Users & Groups so the Aqua session starts on boot)")
	}
	if runnerUser != "" && runnerUser != "root" {
		if u, err := user.Lookup(runnerUser); err == nil {
			// #nosec G204,G702 -- fixed /usr/bin/sudo argv with local passwd username from user.Lookup.
			if err := exec.CommandContext(ctx, "/usr/bin/sudo", "-n", "-u", u.Username, "/usr/bin/sudo", "-n", "/usr/bin/true").Run(); err == nil {
				_, _ = fmt.Fprintf(out, "passwordless sudo (%s): ok\n", u.Username)
			} else {
				_, _ = fmt.Fprintf(out, "passwordless sudo (%s): not enabled (optional; needed for macOS image tuning and HTTPS release cache proxy)\n", u.Username)
			}
		}
	}
	if outSIP, err := exec.CommandContext(ctx, "/usr/bin/csrutil", "status").Output(); err == nil {
		_, _ = fmt.Fprintf(out, "SIP status:                  %s\n", strings.TrimSpace(string(outSIP)))
	}
	_, _ = fmt.Fprintln(out, "\nNext: shut down this VM cleanly (sudo shutdown -h now), then continue bivouac setup on the host.")
}
