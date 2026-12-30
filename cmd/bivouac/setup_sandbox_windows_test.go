//go:build windows && amd64

package main

import (
	"bufio"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/setup"
)

func TestSandboxCheckReservesSharedSlot(t *testing.T) {
	l := paths.Layout{State: t.TempDir()}
	files := control.Files{Dir: l.State}
	lock, err := files.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = lock.Release() }()
	err = (wizard{out: io.Discard}).probeSandbox(t.Context(), l, &config.WinSandbox{}, 8)
	if !errors.Is(err, control.ErrAlreadyRunning) {
		t.Fatalf("probe did not respect manager ownership: %v", err)
	}
}

func TestSandboxSetupSelection(t *testing.T) {
	hcs := &config.Config{Providers: map[string]config.Provider{"windows": {HCS: &config.HCS{}}}}
	sandbox := &config.Config{Providers: map[string]config.Provider{"windows": {WinSandbox: &config.WinSandbox{}}}}
	for _, tc := range []struct {
		flag       string
		saved      *config.Config
		want, fail bool
	}{
		{"", nil, true, false},
		{"hcs", nil, false, false},
		{"invalid", nil, false, true},
		{"", hcs, false, false},
		{"", sandbox, true, false},
		{"hcs", sandbox, false, true},
		{"sandbox", hcs, false, true},
	} {
		if got, err := sandboxSelected(tc.flag, tc.saved); got != tc.want || (err != nil) != tc.fail {
			t.Errorf("flag %q saved %v got %t err %v", tc.flag, tc.saved != nil, got, err)
		}
	}
}

func TestSandboxWindow(t *testing.T) {
	saved := &config.Config{Providers: map[string]config.Provider{"windows": {WinSandbox: &config.WinSandbox{Window: "hidden"}}}}
	for _, tc := range []struct {
		flags       []string
		saved       *config.Config
		reply, want string
	}{
		{nil, nil, "\n", "minimized"},
		{nil, nil, "bad\n2\n", "hidden"},
		{nil, nil, "Visible\n", "visible"},
		{[]string{"--non-interactive"}, nil, "", "minimized"},
		{[]string{"--sandbox-window=hidden"}, nil, "", "hidden"},
		{[]string{"--check-sandbox"}, nil, "", "minimized"},
		{nil, saved, "", "hidden"},
		{[]string{"--check-sandbox", "--sandbox-window", "visible"}, saved, "", "visible"},
	} {
		var in io.Reader = noSetupInput{}
		if tc.reply != "" {
			in = strings.NewReader(tc.reply)
		}
		w, err := parseWizard(tc.flags, in, io.Discard)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := w.sandboxWindow(tc.saved); err != nil || got != tc.want {
			t.Errorf("flags %v reply %q got %q, %v", tc.flags, tc.reply, got, err)
		}
	}
	if _, err := parseWizard([]string{"--check-sandbox", "--sandbox-window=invalid"}, noSetupInput{}, io.Discard); err == nil {
		t.Fatal("accepted invalid window mode")
	}
	w, err := parseWizard([]string{"--sandbox-window=visible"}, noSetupInput{}, io.Discard)
	if err != nil || w.validate(setup.WindowsGuests{Windows: "hcs", Linux: true}, false) == nil || w.validate(setup.WindowsGuests{Windows: "sandbox", Linux: true}, true) == nil {
		t.Fatal("expected a first-install Sandbox option", err)
	}
}

func TestSandboxCheckIsStandalone(t *testing.T) {
	for _, flag := range []string{"--plan", "--windows=hcs", "--pool=pool.toml", "--export-pool=pool.toml"} {
		if !errors.Is(setupCmd(t.Context(), []string{"--check-sandbox", flag}, strings.NewReader(""), io.Discard), errUsage) {
			t.Errorf("check accepted %s", flag)
		}
	}
}

func TestSandboxSetupConsent(t *testing.T) {
	for _, reply := range []string{"", "\n", "no\n", "yes\n"} {
		var out strings.Builder
		w := wizard{in: bufio.NewScanner(strings.NewReader(reply)), out: &out}
		if err := w.trustSandbox(); (err == nil) != (reply == "yes\n") || !strings.Contains(out.String(), "LAN") {
			t.Errorf("reply %q err %v", reply, err)
		}
	}
}

type runnerTransport func(*http.Request) (*http.Response, error)

func (f runnerTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestSandboxSetupDownload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "inputs", "runner.zip")
	pin := fmt.Sprintf("%x", sha256.Sum256([]byte("good")))
	for _, body := range []string{"", "good+", "bad!", "good"} {
		client := &http.Client{Transport: runnerTransport(func(req *http.Request) (*http.Response, error) {
			if req.URL.String() != sandboxRunnerPin().URL("win-x64") || req.Method != "GET" {
				t.Fatal("unexpected request")
			}
			if body == "" {
				return nil, errors.New("private diagnostic")
			}
			return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
		})}
		err := downloadRunner(t.Context(), client, path, 4, pin)
		data, readErr := os.ReadFile(path)
		if body != "good" {
			if err == nil || strings.Contains(err.Error(), "private diagnostic") || !errors.Is(readErr, os.ErrNotExist) {
				t.Fatal("failed download published or leaked details")
			}
			continue
		}
		if err != nil || string(data) != body {
			t.Fatalf("verified ZIP not saved: %v", err)
		}
		if downloadRunner(t.Context(), client, path, 4, pin) == nil {
			t.Fatal("overwrote existing ZIP")
		}
	}
}
