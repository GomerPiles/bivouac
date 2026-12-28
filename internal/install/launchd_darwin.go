// Package install registers bivouac with the host's service manager so the
// daemon starts at login and the durable mode decides what it does.
package install

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"text/template"
	"unicode/utf8"
)

// Label is the default LaunchAgent identifier. Homes selected via BIVOUAC_HOME
// get an isolated label derived from the cleaned absolute home path so they
// never touch the default login item.
const Label = "com.gomerpiles.bivouac"

// plistTemplate escapes every value as XML character data. It sets
// ProcessType=Interactive to avoid Background throttling of VM children, which
// can cause missed guest-agent deadlines.
// AbandonProcessGroup leaves helpers alive for adoption after a crash.
var plistTemplate = template.Must(template.New("plist").Funcs(template.FuncMap{"xml": xmlText}).Parse(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>{{xml .Label}}</string>
	<key>ProgramArguments</key>
	<array>
		<string>{{xml .Binary}}</string>
		<string>run</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<dict>
		<key>SuccessfulExit</key>
		<false/>
	</dict>
	<key>ProcessType</key>
	<string>Interactive</string>
	<key>AbandonProcessGroup</key>
	<true/>
	<key>StandardOutPath</key>
	<string>{{xml .Log}}</string>
	<key>StandardErrorPath</key>
	<string>{{xml .Log}}</string>
	<key>EnvironmentVariables</key>
	<dict>
		<key>PATH</key>
		<string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin</string>{{if .Home}}
		<key>BIVOUAC_HOME</key>
		<string>{{xml .Home}}</string>{{end}}
	</dict>
</dict>
</plist>
`))

func xmlText(s string) (string, error) {
	// XML 1.0 cannot represent most control characters, and EscapeText would
	// silently replace them, naming a different path.
	if !utf8.ValidString(s) || strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return "", fmt.Errorf("plist value %q contains characters launchd cannot represent", s)
	}
	var b strings.Builder
	if err := xml.EscapeText(&b, []byte(s)); err != nil {
		return "", err
	}
	return b.String(), nil
}

func currentLabel() (label, home string, err error) {
	raw := os.Getenv("BIVOUAC_HOME")
	if raw == "" {
		return Label, "", nil
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(abs))
	return fmt.Sprintf("%s.%x", Label, sum[:6]), abs, nil
}

func renderPlist(label, binary, logDir, home string) ([]byte, error) {
	var buf bytes.Buffer
	data := map[string]string{
		"Label":  label,
		"Binary": binary,
		"Log":    filepath.Join(logDir, "launchd.log"),
		"Home":   home,
	}
	if err := plistTemplate.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Paths are the files install touches.
type Paths struct {
	Binary string // absolute path to bivouac
	LogDir string
}

func plistPath(label string) (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(h, "Library", "LaunchAgents", label+".plist"), nil
}

func domain() string { return "gui/" + strconv.Itoa(os.Getuid()) }

// Install writes the LaunchAgent and bootstraps it. The daemon reads the
// durable mode and exits at once when it is off, so installing never starts
// accepting jobs by itself.
func Install(ctx context.Context, p Paths) (string, error) {
	label, home, err := currentLabel()
	if err != nil {
		return "", err
	}
	path, err := plistPath(label)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return "", err
	}
	plist, err := renderPlist(label, p.Binary, p.LogDir, home)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, plist, 0o644); err != nil { //nolint:gosec // launchd needs world-readable plists
		return "", err
	}
	_ = launchctl(ctx, "bootout", domain()+"/"+label)
	if err := launchctl(ctx, "bootstrap", domain(), path); err != nil {
		return path, err
	}
	return path, nil
}

// Uninstall boots the agent out and removes the plist.
func Uninstall(ctx context.Context) error {
	label, _, err := currentLabel()
	if err != nil {
		return err
	}
	path, err := plistPath(label)
	if err != nil {
		return err
	}
	_ = launchctl(ctx, "bootout", domain()+"/"+label)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Kickstart starts the daemon now if it is loaded but not running.
func Kickstart(ctx context.Context) error {
	label, _, err := currentLabel()
	if err != nil {
		return err
	}
	return launchctl(ctx, "kickstart", domain()+"/"+label)
}

// Installed reports whether the plist exists and launchd knows the label.
func Installed(ctx context.Context) (plist string, loaded bool, err error) {
	label, _, err := currentLabel()
	if err != nil {
		return "", false, err
	}
	path, err := plistPath(label)
	if err != nil {
		return "", false, err
	}
	if _, err := os.Stat(path); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return path, false, nil
		}
		return path, false, err
	}
	return path, launchctl(ctx, "print", domain()+"/"+label) == nil, nil
}

func launchctl(ctx context.Context, args ...string) error {
	cmd := exec.CommandContext(ctx, "/bin/launchctl", args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("launchctl %v: %w: %s", args, err, bytes.TrimSpace(stderr.Bytes()))
	}
	return nil
}
