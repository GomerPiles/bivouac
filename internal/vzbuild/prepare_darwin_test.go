package vzbuild

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/guestagent"
	"github.com/GomerPiles/bivouac/internal/vm"
)

func darwinBaselineFixture(t *testing.T, f *factory, name string, prepared bool) {
	t.Helper()
	dir := f.store.Dir(name)
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	m := vm.Manifest{
		Version: vm.ManifestVersion, OS: "darwin", Arch: "arm64", CPU: 4, CPUMin: 2, MemoryMiB: 8192, MemoryMinMiB: 4096,
		MAC: "86:a8:41:17:aa:30", MacOS: &vm.MacOSPlatform{HardwareModel: []byte("hw"), MachineID: []byte("id")},
		Guest: vm.Guest{AgentVersion: guestagent.Version, RunnerDir: "/Users/admin/actions-runner", Sudo: true},
	}
	if prepared {
		m.Prepared = &vm.Prepared{Source: "imported", ProfileSHA256: strings.Repeat("a", 64), Keep: []string{}, OSBuild: "26A434"}
	}
	if err := vm.WriteManifest(dir, m); err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{vm.DiskFile, vm.NVRAMFile} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(file), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPrepareRecordKind(t *testing.T) {
	id := strings.Repeat("d", 32)
	r := factoryRecord{Owner: factoryOwner, ID: id, Source: "imported", Target: "prepared", Phase: "staging", BuildDir: ".build-" + id, GateDir: ".gate-" + id}
	if err := r.validate(); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*factoryRecord){
		"both":   func(r *factoryRecord) { r.Recipe = "ubuntu-24.04-arm64-vz-runner" },
		"same":   func(r *factoryRecord) { r.Source = r.Target },
		"source": func(r *factoryRecord) { r.Source = "bivouac-macos-1" },
		"none":   func(r *factoryRecord) { r.Source = "" },
	} {
		c := r
		mutate(&c)
		if c.validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestPrepareReplaceGuardMatchesKind(t *testing.T) {
	f := factoryFixture(t)
	darwinBaselineFixture(t, f, "imported", false)
	darwinBaselineFixture(t, f, "prepared", true)
	buildManifestFixture(t, f.store.Dir("built"), true)
	if f.advisoryTarget("imported", true, true) == nil {
		t.Fatal("imported baseline replaceable by preparation")
	}
	if err := f.advisoryTarget("prepared", true, true); err != nil {
		t.Fatal(err)
	}
	if f.advisoryTarget("prepared", true, false) == nil || f.advisoryTarget("built", true, true) == nil {
		t.Fatal("factory kinds replace each other")
	}
	if f.advisoryTarget("prepared", false, true) == nil {
		t.Fatal("existing target accepted without --replace")
	}
}

func TestCheckPrepareSource(t *testing.T) {
	f := factoryFixture(t)
	darwinBaselineFixture(t, f, "imported", false)
	if err := checkPrepareSource(f.store, "imported"); err != nil {
		t.Fatal(err)
	}
	darwinBaselineFixture(t, f, "prepared", true)
	buildManifestFixture(t, f.store.Dir("linux"), true)
	for _, name := range []string{"prepared", "linux", "missing"} {
		if checkPrepareSource(f.store, name) == nil {
			t.Errorf("%s accepted", name)
		}
	}
	m, _ := vm.ReadManifest(f.store.Dir("imported"))
	m.Guest.Sudo = false
	if err := vm.WriteManifest(f.store.Dir("imported"), m); err != nil {
		t.Fatal(err)
	}
	if err := checkPrepareSource(f.store, "imported"); err == nil || !strings.Contains(err.Error(), "sudo") {
		t.Fatal("source without sudo accepted", err)
	}
}

func TestCloneBaselineToFactory(t *testing.T) {
	f := factoryFixture(t)
	darwinBaselineFixture(t, f, "prepared", true)
	build := ".build-" + strings.Repeat("e", 32)
	if f.store.CloneBaselineToFactory("prepared", build, 1, 0) == nil {
		t.Fatal("clone into a missing directory accepted")
	}
	if err := os.Mkdir(f.store.Dir(build), 0700); err != nil {
		t.Fatal(err)
	}
	if err := f.store.CloneBaselineToFactory("prepared", build, 1, 16384); err != nil {
		t.Fatal(err)
	}
	m, err := vm.ReadManifest(f.store.Dir(build))
	if err != nil {
		t.Fatal(err)
	}
	if m.Prepared != nil || m.CPU != 2 || m.MemoryMiB != 16384 || m.MAC == "86:a8:41:17:aa:30" {
		t.Fatalf("clone manifest %+v", m)
	}
	if data, err := os.ReadFile(filepath.Join(f.store.Dir(build), vm.DiskFile)); err != nil || string(data) != vm.DiskFile {
		t.Fatal("disk not cloned", err)
	}
	if f.store.CloneBaselineToFactory("prepared", build, 0, 0) == nil {
		t.Fatal("clone into a non-empty directory accepted")
	}
	if f.store.CloneBaselineToFactory("prepared", ".gate-"+strings.Repeat("e", 32), 0, 0) == nil {
		t.Fatal("clone outside a build directory accepted")
	}
}

func topOutput(idle string) []byte {
	return []byte("CPU usage: 1% user, 1% sys, 10% idle\nCPU usage: 1% user, 1% sys, " + idle + "% idle\n")
}

func TestSettle(t *testing.T) {
	samples := []string{"95", "40", "91", "92", "99", "99"}
	calls := 0
	run := func(context.Context, []string, io.Reader, int) ([]byte, error) {
		calls++
		return topOutput(samples[calls-1]), nil
	}
	if _, timedOut, err := settle(context.Background(), run, time.Hour); err != nil || timedOut || calls != 5 {
		t.Fatalf("calls %d timedOut %v err %v", calls, timedOut, err)
	}
	busy := func(context.Context, []string, io.Reader, int) ([]byte, error) { return topOutput("5"), nil }
	if _, timedOut, err := settle(context.Background(), busy, 0); err != nil || !timedOut {
		t.Fatal("busy guest did not time out", err)
	}
	failing := func(context.Context, []string, io.Reader, int) ([]byte, error) { return nil, errors.New("agent gone") }
	if _, _, err := settle(context.Background(), failing, time.Hour); err == nil {
		t.Fatal("sampling failure ignored")
	}
}
