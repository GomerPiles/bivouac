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
	"golang.org/x/sys/unix"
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

func newShortLayout(t *testing.T) paths.Layout {
	t.Helper()
	root, err := os.MkdirTemp("/tmp", "biv-rb-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	l := paths.Layout{VMs: filepath.Join(root, "vms"), State: filepath.Join(root, "state"), Logs: filepath.Join(root, "logs")}
	for _, d := range []string{l.VMs, l.State, l.Logs} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return l
}

func TestLiveSwapRetainsPreviousAndRollbackSetsHold(t *testing.T) {
	layout := newShortLayout(t)
	daemon := control.Files{Dir: layout.State}
	daemonLock, err := daemon.Acquire()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = daemonLock.Release() }()

	const target = "linux-ci"
	v1Hash := strings.Repeat("1", 64)
	v2Hash := strings.Repeat("2", 64)
	v3Hash := strings.Repeat("3", 64)
	t1 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 20, 0, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	writeFactoryBaseline(t, filepath.Join(layout.VMs, target), v1Hash, t1)

	liveSwap := func(buildID, hash string, builtAt time.Time) {
		f, err := openFactory(layout.VMs, daemon)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.lock.Close() }()
		if err := f.advisoryTargetMode(target, true, true, false); err != nil {
			t.Fatalf("advisoryTargetMode failed: %v", err)
		}
		buildName := ".build-" + buildID
		buildDir := f.store.Dir(buildName)
		writeFactoryBaseline(t, buildDir, hash, builtAt)
		id, err := fileIdentity(buildDir)
		if err != nil {
			t.Fatal(err)
		}
		rec := factoryRecord{Owner: factoryOwner, ID: buildID, Recipe: vzrecipe.DefaultName, Target: target, BuildDir: buildName, GateDir: ".gate-" + buildID, Build: id}
		if err := f.publishMode(&rec, true, true); err != nil {
			t.Fatalf("publishMode live swap failed: %v", err)
		}
	}

	liveSwap(strings.Repeat("a", 32), v2Hash, t2)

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

	// Roll back to v1 while daemon lock is held; RollbackHeld must be set.
	restored, err := Rollback(context.Background(), layout, target)
	if err != nil {
		t.Fatalf("Rollback failed: %v", err)
	}
	if restored.Build.HelperSHA256 != v1Hash {
		t.Fatalf("expected v1 after rollback, got %s", restored.Build.HelperSHA256)
	}
	if !RollbackHeld(layout.VMs, target) {
		t.Fatal("expected RollbackHeld=true after rollback")
	}

	// A subsequent explicit live swap rotates the previous slot safely and clears the hold.
	liveSwap(strings.Repeat("b", 32), v3Hash, t3)
	if RollbackHeld(layout.VMs, target) {
		t.Fatal("expected RollbackHeld cleared after explicit live swap")
	}
	curM, _ = vm.ReadManifest(filepath.Join(layout.VMs, target))
	prevM, ok = PreviousBaseline(layout.VMs, target)
	if curM.Build.HelperSHA256 != v3Hash || !ok || prevM.Build.HelperSHA256 != v1Hash {
		t.Fatalf("unexpected post-rotation state: cur=%+v prevOk=%v prev=%+v", curM.Build, ok, prevM.Build)
	}
}

func TestLiveSwapRefusesUnrecognizedPreviousWithoutMutatingActive(t *testing.T) {
	for _, kind := range []string{"unrecognized-dir", "regular-file"} {
		t.Run(kind, func(t *testing.T) {
			layout := newShortLayout(t)
			daemon := control.Files{Dir: layout.State}
			const target = "linux-ci"
			v1Hash := strings.Repeat("1", 64)
			v2Hash := strings.Repeat("2", 64)
			writeFactoryBaseline(t, filepath.Join(layout.VMs, target), v1Hash, time.Now().UTC())

			prevPath := filepath.Join(layout.VMs, previousName(target))
			sentinel := filepath.Join(prevPath, "keep-me.txt")
			if kind == "unrecognized-dir" {
				if err := os.MkdirAll(prevPath, 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(sentinel, []byte("precious"), 0o600); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.WriteFile(prevPath, []byte("file-blocker"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			f, err := openFactory(layout.VMs, daemon)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.lock.Close() }()

			if err := f.advisoryTargetMode(target, true, true, false); err == nil {
				t.Fatalf("advisoryTargetMode accepted %s at rollback slot", kind)
			}
			buildID := strings.Repeat("c", 32)
			buildDir := f.store.Dir(".build-" + buildID)
			writeFactoryBaseline(t, buildDir, v2Hash, time.Now().UTC())
			id, _ := fileIdentity(buildDir)
			rec := factoryRecord{Owner: factoryOwner, ID: buildID, Recipe: vzrecipe.DefaultName, Target: target, BuildDir: ".build-" + buildID, GateDir: ".gate-" + buildID, Build: id}
			if err := f.publishMode(&rec, true, true); err == nil {
				t.Fatalf("publishMode accepted %s at rollback slot", kind)
			}

			// Active baseline MUST remain v1 and unrelated data MUST remain intact.
			curM, err := vm.ReadManifest(filepath.Join(layout.VMs, target))
			if err != nil || curM.Build.HelperSHA256 != v1Hash {
				t.Fatalf("failed live swap replaced active baseline: %+v err=%v", curM.Build, err)
			}
			if kind == "unrecognized-dir" {
				if got, err := os.ReadFile(sentinel); err != nil || string(got) != "precious" {
					t.Fatalf("unrelated file in rollback slot was deleted or modified: %q err=%v", got, err)
				}
			} else {
				if got, err := os.ReadFile(prevPath); err != nil || string(got) != "file-blocker" {
					t.Fatalf("regular file at rollback slot was deleted or modified: %q err=%v", got, err)
				}
			}
		})
	}
}

func TestRecoverLiveSwapAfterFirstRenameCompletesRotation(t *testing.T) {
	layout := newShortLayout(t)
	daemon := control.Files{Dir: layout.State}
	const target = "linux-ci"
	v1Hash := strings.Repeat("1", 64)
	v2Hash := strings.Repeat("2", 64)
	writeFactoryBaseline(t, filepath.Join(layout.VMs, target), v1Hash, time.Now().UTC())

	f, err := openFactory(layout.VMs, daemon)
	if err != nil {
		t.Fatal(err)
	}
	buildID := strings.Repeat("d", 32)
	buildDir := f.store.Dir(".build-" + buildID)
	writeFactoryBaseline(t, buildDir, v2Hash, time.Now().UTC())

	oldID, _ := fileIdentity(f.store.Dir(target))
	newID, _ := fileIdentity(buildDir)
	rec := factoryRecord{
		Owner: factoryOwner, ID: buildID, Recipe: vzrecipe.DefaultName, Target: target,
		BuildDir: ".build-" + buildID, GateDir: ".gate-" + buildID,
		Phase: "swap", LiveSwap: true, Build: newID, New: newID, Old: oldID,
	}
	if err := writeRecord(f.dir, rec); err != nil {
		t.Fatal(err)
	}
	// Simulate crash right after first rename (target=v2, .build=v1, .previous absent).
	if err := unix.RenamexNp(buildDir, f.store.Dir(target), unix.RENAME_SWAP); err != nil {
		t.Fatal(err)
	}
	if err := f.recover(context.Background()); err != nil {
		t.Fatalf("recover failed: %v", err)
	}
	_ = f.lock.Close()

	// Recovery must keep v2 active AND preserve v1 at .previous-linux-ci (not delete it!).
	curM, err := vm.ReadManifest(filepath.Join(layout.VMs, target))
	if err != nil || curM.Build.HelperSHA256 != v2Hash {
		t.Fatalf("expected v2 active after recovery, got %+v err=%v", curM.Build, err)
	}
	prevM, ok := PreviousBaseline(layout.VMs, target)
	if !ok || prevM.Build.HelperSHA256 != v1Hash {
		t.Fatalf("expected v1 preserved in rollback slot after recovery, got ok=%v %+v", ok, prevM.Build)
	}
}
