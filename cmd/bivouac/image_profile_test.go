package main

import (
	"os"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/guesttune"
	"github.com/GomerPiles/bivouac/internal/vm"
)

func preparedManifest(sha string) vm.Manifest {
	return vm.Manifest{
		Version: vm.ManifestVersion, OS: "darwin", Arch: "arm64", CPU: 4, MemoryMiB: 8192, MAC: "86:a8:41:17:aa:30",
		MacOS:    &vm.MacOSPlatform{HardwareModel: []byte("hw"), MachineID: []byte("id")},
		Guest:    vm.Guest{AgentVersion: 1, RunnerDir: "/Users/admin/actions-runner", Sudo: true},
		Prepared: &vm.Prepared{Source: "imported", ProfileSHA256: sha, Keep: []string{}, OSBuild: "26A434"},
	}
}

func TestProfileState(t *testing.T) {
	plan, err := guesttune.MacOS().Plan(guesttune.Options{})
	if err != nil {
		t.Fatal(err)
	}
	macOS := config.Provider{Type: "vz", VZ: &config.VZ{}}
	if level, _ := profileState(preparedManifest(plan.SHA256()), macOS); level != "PASS" {
		t.Fatal("matching profile not accepted", level)
	}
	kept := macOS
	kept.Image = config.Image{Keep: []string{"siri"}}
	if level, detail := profileState(preparedManifest(plan.SHA256()), kept); level != "WARN" || !strings.Contains(detail, "--replace") {
		t.Fatal("changed profile not reported", level, detail)
	}
	m := preparedManifest(plan.SHA256())
	m.Prepared = nil
	if level, detail := profileState(m, macOS); level != "WARN" || !strings.Contains(detail, "image build") {
		t.Fatal("unprepared baseline not reported", level, detail)
	}
	linux := config.Provider{Type: "vz", VZ: &config.VZ{GuestOS: "linux"}}
	lplan, _ := guesttune.Linux().Plan(guesttune.Options{})
	built := vm.Manifest{OS: "linux", Build: &vm.Build{ProfileSHA256: lplan.SHA256()}}
	if level, _ := profileState(built, linux); level != "PASS" {
		t.Fatal("built Linux profile not accepted", level)
	}
	built.Build.ProfileSHA256 = ""
	if level, detail := profileState(built, linux); level != "WARN" || !strings.Contains(detail, "--replace") {
		t.Fatal("pre-profile build not reported", level, detail)
	}
	if level, _ := profileState(vm.Manifest{OS: "linux"}, linux); level != "WARN" {
		t.Fatal("imported Linux baseline not reported", level)
	}
}

func TestPrepareSource(t *testing.T) {
	store := vm.Store(t.TempDir())
	if s, err := prepareSource(store, "explicit", "anything"); err != nil || s != "explicit" {
		t.Fatal(s, err)
	}
	if _, err := prepareSource(store, "", "missing"); err == nil || !strings.Contains(err.Error(), "--source") {
		t.Fatal("missing target without --source accepted", err)
	}
	for name, prepared := range map[string]bool{"imported": false, "ci": true} {
		m := preparedManifest(strings.Repeat("a", 64))
		if !prepared {
			m.Prepared = nil
		}
		if err := os.MkdirAll(store.Dir(name), 0700); err != nil {
			t.Fatal(err)
		}
		if err := vm.WriteManifest(store.Dir(name), m); err != nil {
			t.Fatal(err)
		}
	}
	if s, err := prepareSource(store, "", "ci"); err != nil || s != "imported" {
		t.Fatal("recorded source not reused", s, err)
	}
	if _, err := prepareSource(store, "", "imported"); err == nil || !strings.Contains(err.Error(), "image build --source imported imported-ci") {
		t.Fatal("imported target not redirected", err)
	}
}
