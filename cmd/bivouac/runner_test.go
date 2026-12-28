package main

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/github"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/runner"
)

func TestRunnerProviderTargets(t *testing.T) {
	e := env{layout: paths.Layout{State: t.TempDir()}}
	cfg := &config.Config{GitHub: config.GitHub{URL: "https://github.com/example-org/repo"}, Providers: map[string]config.Provider{
		"desktop": {Type: "winsandbox"},
		"windows": {Type: "hcs"},
		"linux":   {Type: "crosvm"},
		"arm":     {Type: "vz", VZ: &config.VZ{GuestOS: "linux"}},
		"macos":   {Type: "vz", VZ: &config.VZ{}},
	}}
	stores := e.runnerStores(cfg)
	for name, want := range map[string]runner.Target{
		"desktop": "win-x64", "windows": "win-x64", "linux": "linux-x64", "arm": "linux-arm64", "macos": "osx-arm64",
	} {
		store := stores[name]
		if store == nil || store.Target != want || store.Dir != filepath.Join(e.layout.State, "runners", name+"-"+string(want)) {
			t.Errorf("provider %s store %+v", name, store)
		}
	}
	client := &github.JITClient{}
	if src, err := runnerSource(cfg, github.AppAuth{}, client); err != nil || src.Retirement != client {
		t.Fatal("did not reuse JIT client", err)
	}
	for _, u := range []string{"https://github.example.org/org", "https://github.com.example.org/org", "http://github.com/org"} {
		cfg.GitHub.URL = u
		if len(e.runnerStores(cfg)) != 0 {
			t.Errorf("enabled public updates for %q", u)
		}
	}
}

func TestRunnerArguments(t *testing.T) {
	for _, tc := range []struct{ command, provider, pin string }{
		{"status", "", ""},
		{"update --provider linux", "linux", ""},
		{"rollback --provider=windows", "windows", ""},
		{"unpin", "", "auto"},
		{"pin 2.339.1", "", "2.339.1"},
		{"pin --provider windows 2.339.1", "windows", "2.339.1"},
		{"pin 2.339.1 --provider linux", "linux", "2.339.1"},
	} {
		name, pin, err := runnerArgs(strings.Fields(tc.command))
		if err != nil || name != tc.provider || pin != tc.pin {
			t.Errorf("%s parsed as %q %q, %v", tc.command, name, pin, err)
		}
	}
	for _, input := range []string{
		"", "delete", "pin", "pin auto", "pin 2.1.0 --bad", "pin 2.1.0 extra", "pin --provider windows",
		"update --provider=", "update --provider linux --provider windows", "rollback 2.339.1", "unpin extra",
	} {
		if _, _, err := runnerArgs(strings.Fields(input)); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}

func TestRunnerCLIWithoutCredentials(t *testing.T) {
	dir := t.TempDir()
	e := env{layout: paths.Layout{Config: filepath.Join(dir, "config.toml"), State: filepath.Join(dir, "state")}}
	var b bytes.Buffer
	if err := e.runnerCmd(t.Context(), []string{"--help"}, &b); err != nil || !strings.Contains(b.String(), "pin VERSION") {
		t.Fatal("help requires configuration", err)
	}
	cfg := config.Example + `
[providers.other]
type = "vz"
scaleset = "bivouac-other"
[providers.other.vz]
baseline = "ci-other"
host_vm_limit = 2
foreign_slots = 1
`
	if err := os.WriteFile(e.layout.Config, []byte(cfg), 0600); err != nil {
		t.Fatal(err)
	}
	b.Reset()
	if err := e.runnerCmd(t.Context(), []string{"status", "--provider", "other"}, &b); err != nil ||
		!strings.Contains(b.String(), "runner other: osx-arm64") || strings.Contains(b.String(), "macos") {
		t.Fatalf("status output %q, %v", b.String(), err)
	}
	if _, err := os.Stat(e.layout.State); !os.IsNotExist(err) {
		t.Fatal("status modified state", err)
	}
	if err := e.runnerCmd(t.Context(), []string{"update", "--provider", "unknown"}, io.Discard); err == nil || !strings.Contains(err.Error(), "no runner provider") {
		t.Fatal("update should reject unknown provider before authentication", err)
	}
	if err := e.runnerCmd(t.Context(), []string{"rollback", "--provider", "macos"}, io.Discard); err == nil || !strings.Contains(err.Error(), "no verified previous runner") {
		t.Fatal("expected local rollback refusal", err)
	}
}
