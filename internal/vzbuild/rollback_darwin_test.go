//go:build darwin

package vzbuild

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/guestagent"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/vm"
	"github.com/GomerPiles/bivouac/internal/vzrecipe"
)

func writeFactoryBaseline(t *testing.T, dir, helperHash string, builtAt time.Time) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, vm.DiskFile), []byte("disk-"+helperHash[:8]), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := vm.NewLinuxManifest(4, 4)
	if err != nil {
		t.Fatal(err)
	}
	r := vzrecipe.Registry()[0]
	m.Guest.AgentVersion = guestagent.Version
	m.Build = &vm.Build{
		Recipe:       r.Name,
		SourceURL:    r.Source.URLs[0],
		SourceSHA256: r.Source.SHA256,
		RunnerURL:    r.Runner.URLs[0],
		RunnerSHA256: r.Runner.SHA256,
		HelperSHA256: helperHash,
		HostSHA256:   strings.Repeat("f", 64),
		DiskBytes:    64 * vzrecipe.GiB,
		BuiltAt:      builtAt,
	}
	if err := vm.WriteManifest(dir, m); err != nil {
		t.Fatal(err)
	}
}

func TestLiveSwapRetainsPreviousAndRollbackRestores(t *testing.T) {
	root, err := os.MkdirTemp("/tmp", "biv-rb-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	layout := paths.Layout{VMs: filepath.Join(root, "vms"), State: filepath.Join(root, "state"), Logs: filepath.Join(root, "logs")}
	if err := os.MkdirAll(layout.VMs, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(layout.State, 0o700); err != nil {
		t.Fatal(err)
	}
	daemon := control.Files{Dir: layout.State}
	// Hold the daemon lock to prove LiveSwap works with a live daemon!
	daemonLock, err := daemon.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = daemonLock.Release() }()

	const target = "linux-ci"
	v1Hash := strings.Repeat("1", 64)
	v2Hash := strings.Repeat("2", 64)
	t1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	writeFactoryBaseline(t, filepath.Join(layout.VMs, target), v1Hash, t1)

	f, err := openFactory(layout.VMs, daemon)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.advisoryTargetMode(target, true, true, false); err != nil {
		_ = f.lock.Close()
		t.Fatalf("advisoryTargetMode refused live swap while daemon held lock: %v", err)
	}
	buildID := strings.Repeat("a", 32)
	buildName := ".build-" + buildID
	buildDir := f.store.Dir(buildName)
	writeFactoryBaseline(t, buildDir, v2Hash, t2)
	id, err := fileIdentity(buildDir)
	if err != nil {
		_ = f.lock.Close()
		t.Fatal(err)
	}
	rec := factoryRecord{Owner: factoryOwner, ID: buildID, Recipe: vzrecipe.DefaultName, Target: target, BuildDir: buildName, GateDir: ".gate-" + buildID, Build: id}
	if err := f.publishMode(&rec, true, true); err != nil {
		_ = f.lock.Close()
		t.Fatalf("publishMode live swap failed: %v", err)
	}
	_ = f.lock.Close()

	// Active baseline must now be v2; previous must be v1; List() must hide .previous-.
	curM, err := vm.ReadManifest(filepath.Join(layout.VMs, target))
	if err != nil || curM.Build.HelperSHA256 != v2Hash || !curM.Build.BuiltAt.Equal(t2) {
		t.Fatalf("expected v2 active, got %+v err=%v", curM.Build, err)
	}
	prevM, ok := PreviousBaseline(layout.VMs, target)
	if !ok || prevM.Build.HelperSHA256 != v1Hash {
		t.Fatalf("expected v1 retained as previous, got ok=%v %+v", ok, prevM.Build)
	}
	entries, err := vm.Store(layout.VMs).List()
	if err != nil || len(entries) != 1 || entries[0].Name != target {
		t.Fatalf("List() leaked hidden rollback/lock entries: %+v err=%v", entries, err)
	}

	// Roll back to v1 while daemon lock is still held!
	restored, err := Rollback(context.Background(), layout, target)
	if err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	if restored.Build.HelperSHA256 != v1Hash {
		t.Fatalf("expected v1 after rollback, got %s", restored.Build.HelperSHA256)
	}
	curM, err = vm.ReadManifest(filepath.Join(layout.VMs, target))
	if err != nil || curM.Build.HelperSHA256 != v1Hash {
		t.Fatalf("active baseline not restored to v1: %+v err=%v", curM.Build, err)
	}
	// Rollback is reversible: previous is now v2.
	prevM, ok = PreviousBaseline(layout.VMs, target)
	if !ok || prevM.Build.HelperSHA256 != v2Hash {
		t.Fatalf("expected v2 in previous after rollback, got ok=%v %+v", ok, prevM.Build)
	}
}
