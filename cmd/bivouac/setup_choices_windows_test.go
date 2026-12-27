//go:build windows && amd64

package main

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/github"
	"github.com/GomerPiles/bivouac/internal/guestagent"
	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/GomerPiles/bivouac/internal/vmhost"
	"golang.org/x/sys/windows"
)

type noSetupInput struct{}

func (noSetupInput) Read([]byte) (int, error) { panic("unexpected setup prompt") }

func TestWizardBackend(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"\n", "sandbox"}, {"1\n", "sandbox"}, {"2\n", "hcs"}, {"HCS\n", "hcs"}, {"bad\nSandbox\n", "sandbox"},
	} {
		var out strings.Builder
		w, err := parseWizard(nil, strings.NewReader(tc.input), &out)
		if err != nil {
			t.Fatal(err)
		}
		got, err := w.backend()
		if err != nil || got != tc.want {
			t.Fatalf("backend for %q: %q %v", tc.input, got, err)
		}
		for _, s := range []string{"trusted", "LAN", "caching", "prepared image", "[sandbox]"} {
			if !strings.Contains(out.String(), s) {
				t.Errorf("missing guidance %q", s)
			}
		}
	}
}

func TestWizardDefaults(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		input string
		want  bool
	}{
		{nil, "\n", true}, {nil, "", false}, {nil, "maybe\nn\n", false},
		{[]string{"--download-runner=false"}, "yes\n", false},
		{[]string{"--non-interactive"}, "yes\n", false},
		{[]string{"--non-interactive", "--download-runner"}, "", true},
	} {
		w, err := parseWizard(tc.args, strings.NewReader(tc.input), io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		ok, err := w.confirm("download-runner", "Download?", true)
		if err != nil || ok != tc.want {
			t.Errorf("flags %v, input %q: %v, %v", tc.args, tc.input, ok, err)
		}
	}
	// Flags should consume no input, so the first line still answers the trust question.
	w, err := parseWizard([]string{"--windows", "sandbox", "--ssh-key", "key-file"}, strings.NewReader("yes\n\n"), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := w.backend(); err != nil || b != "sandbox" {
		t.Fatal(b, err)
	}
	if v, err := w.value("ssh-key", "SSH key", ""); err != nil || v != "key-file" {
		t.Fatal(v, err)
	}
	if err := w.trustSandbox(); err != nil {
		t.Fatal(err)
	}
	if yes, err := w.confirm("save", "Save?", false); err != nil || yes {
		t.Fatal("blank consent accepted", err)
	}
}

func TestUnattendedSetupRequiredInputs(t *testing.T) {
	if windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("setup requires an ordinary user")
	}
	l := setupHome(t)
	var out strings.Builder
	err := setupCmd(t.Context(), []string{"--non-interactive"}, noSetupInput{}, &out)
	if err == nil {
		t.Fatal("accepted missing inputs")
	}
	for _, flag := range []string{"--pool", "--linux", "--ssh-key", "--app-key-file", "--save", "--trust-sandbox"} {
		if !strings.Contains(err.Error(), flag) {
			t.Errorf("missing %s in %v", flag, err)
		}
	}
	if _, err = os.Stat(l.State); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("setup changed state")
	}
	if strings.Contains(out.String(), "> ") {
		t.Fatal("printed a prompt")
	}
}

func TestUnattendedWizard(t *testing.T) {
	args := []string{"--non-interactive", "--pool", "pool.toml", "--linux", portableLinuxFile, "--ssh-key", "identity", "--app-key-file", "app.pem", "--save", "--trust-sandbox"}
	for _, tc := range []struct {
		extra []string
		want  string
	}{
		{nil, ""}, {[]string{"--enroll"}, "enroll"}, {[]string{"--enroll", "--start-at-login"}, "enroll install"}, {[]string{"--enroll", "--start-at-login", "--accept-jobs"}, "enroll install start"},
	} {
		var out strings.Builder
		w, err := parseWizard(append(args, tc.extra...), noSetupInput{}, &out)
		if err != nil {
			t.Fatal(err)
		}
		if err = w.validate(true, false); err != nil {
			t.Fatal(err)
		}
		if err = w.trustSandbox(); err != nil {
			t.Fatal(err)
		}
		if ok, err := w.confirm("save", "Save?", false); !ok || err != nil {
			t.Fatal("save", err)
		}
		if v, err := w.value("app-key-file", "PEM", ""); v != "app.pem" || err != nil {
			t.Fatal("key input", err)
		}
		c := &config.Config{Providers: map[string]config.Provider{"windows": {Type: "winsandbox"}, "linux": {Type: "crosvm"}}}
		p := setup.Pool{URL: "https://github.com/example", AppClientID: "123", AppInstallationID: 42, RunnerGroup: "Default", WindowsLabels: []string{"Windows"}, LinuxLabels: []string{"Linux"}}
		if err := p.Apply(c, "0123456789abcdef"); err != nil {
			t.Fatal(err)
		}
		var calls string
		ok, err := w.enroll(t.Context(), c, func() (github.ScaleSets, error) { calls = "enroll"; return github.NewFake(), nil })
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			err = w.startup(t.Context(), func(context.Context) error { calls += " install"; return nil }, func(context.Context) error { calls += " start"; return nil })
		}
		if err != nil || calls != tc.want || strings.Contains(out.String(), "> ") || strings.Contains(out.String(), "app.pem") {
			t.Fatal("unexpected unattended actions or output", calls, err)
		}
	}
}

func TestWizardFlagConflicts(t *testing.T) {
	for _, args := range [][]string{
		{"--start-at-login"}, {"--enroll", "--accept-jobs"}, {"--pool="}, {"--plan", "--save"}, {"--check-sandbox", "--enroll"}, {"--windows-image", "x"}, {"--linux", portableLinuxFile, "--linux-user", "custom"},
	} {
		w, err := parseWizard(args, noSetupInput{}, io.Discard)
		if err == nil {
			err = w.validate(true, false)
		}
		if err == nil {
			t.Errorf("accepted %v", args)
		}
	}
	w, err := parseWizard([]string{"--non-interactive", "--trust-sandbox", "--enroll"}, noSetupInput{}, io.Discard)
	if err != nil || w.validate(true, true) != nil || w.validate(false, true) == nil {
		t.Fatal("invalid resume handling", err)
	}
	w, err = parseWizard([]string{"--non-interactive", "--windows=hcs"}, noSetupInput{}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.windowsImage(vmhost.Info{Images: []string{"one", "two"}, MaxCPU: 8, MaxMemoryMB: 8192, ImageContracts: map[string]int{"one": guestagent.WindowsContract, "two": guestagent.WindowsContract}, ImageGuests: map[string]vmhost.ImageGuest{"one": {Name: "first", User: "runner"}, "two": {Name: "second", User: "runner"}}}, setup.Sizing{CPU: 8, MemoryGB: 8}); err == nil || !strings.Contains(err.Error(), "--windows-image") {
		t.Fatal("ambiguous image", err)
	}
}

func TestWizardHelp(t *testing.T) {
	var out strings.Builder
	if err := setupCmd(t.Context(), []string{"--help"}, noSetupInput{}, &out); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"--non-interactive", "--accept-jobs", "--app-key-file", "--save"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("missing %s", s)
		}
	}
}
