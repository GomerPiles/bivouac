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

func TestPreparedState(t *testing.T) {
	plan, err := guesttune.PlanMacOS(guesttune.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if level, _ := preparedState(preparedManifest(plan.SHA256()), config.VZPrepare{}); level != "PASS" {
		t.Fatal("matching profile not accepted", level)
	}
	if level, detail := preparedState(preparedManifest(plan.SHA256()), config.VZPrepare{Keep: []string{"siri"}}); level != "WARN" || !strings.Contains(detail, "--replace") {
		t.Fatal("changed profile not reported", level, detail)
	}
	m := preparedManifest(plan.SHA256())
	m.Prepared = nil
	if level, detail := preparedState(m, config.VZPrepare{}); level != "WARN" || !strings.Contains(detail, "vz prepare") {
		t.Fatal("unprepared baseline not reported", level, detail)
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
	if _, err := prepareSource(store, "", "imported"); err == nil || !strings.Contains(err.Error(), "--source imported imported-ci") {
		t.Fatal("imported target not redirected", err)
	}
}
