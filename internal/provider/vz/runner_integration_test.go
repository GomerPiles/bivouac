//go:build integration && darwin

package vz

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/linuxguest"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/runner"
	"github.com/GomerPiles/bivouac/internal/state"
	"github.com/GomerPiles/bivouac/internal/vm"
)

// TestRealVZRunnerUpdates exercises live Apple Silicon runner archive delivery,
// verification, listener startup, diagnostics, adoption, active-guest version
// changes, container-pair validation probes, and pre-PR-92 Linux helper
// detection in an isolated BIVOUAC_HOME without touching GitHub registrations.
func TestRealVZRunnerUpdates(t *testing.T) {
	exe := os.Getenv("BIVOUAC_EXE")
	if exe == "" || os.Getenv("BIVOUAC_HOME") == "" {
		t.Skip("isolated runner-update integration environment not configured")
	}
	if os.Getenv("BIVOUAC_VZ_CAPACITY_CONFIRMED") != "1" {
		t.Fatal("confirm isolated CPU/memory/macOS slot reservations before live validation")
	}
	layout, err := paths.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if err := layout.Ensure(); err != nil {
		t.Fatal(err)
	}
	lock, err := (control.Files{Dir: layout.State}).Acquire()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = lock.Release() })
	records, err := state.Open(layout.State, func() string { return "runner-lab" })
	if err != nil || len(records.List()) != 0 {
		t.Fatalf("isolated lab home has retained records: %v %d", err, len(records.List()))
	}

	if oldBaseline, oldHelper := os.Getenv("BIVOUAC_VZ_OLD_LINUX_BASELINE"), os.Getenv("BIVOUAC_OLD_LINUX_HELPER"); oldBaseline != "" && oldHelper != "" {
		t.Run("linux-old-helper", func(t *testing.T) {
			runLinuxOldHelperLab(t, layout, records, exe, oldBaseline, oldHelper)
		})
	}
	if baseline := os.Getenv("BIVOUAC_VZ_BASELINE"); baseline != "" {
		t.Run("darwin", func(t *testing.T) {
			runDarwinRunnerLab(t, layout, records, exe, baseline, os.Getenv("BIVOUAC_VZ_LINUX_BASELINE"), os.Getenv("BIVOUAC_LINUX_HELPER"))
		})
	}
	if linuxBaseline, linuxHelper := os.Getenv("BIVOUAC_VZ_LINUX_BASELINE"), os.Getenv("BIVOUAC_LINUX_HELPER"); linuxBaseline != "" && linuxHelper != "" {
		t.Run("linux", func(t *testing.T) {
			runLinuxRunnerLab(t, layout, records, exe, linuxBaseline, linuxHelper)
		})
	}
}

func stagedArchive(t *testing.T, dir, version, wantSHA string) runner.Archive {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		sha := strings.TrimSuffix(e.Name(), ".tar.gz")
		if wantSHA != "" && sha != wantSHA {
			continue
		}
		info, err := e.Info()
		if err != nil {
			t.Fatal(err)
		}
		return runner.Archive{Path: filepath.Join(dir, e.Name()), SHA256: sha, Size: info.Size(), Version: version}
	}
	t.Fatalf("no staged archive for version %s (sha=%q) in %s", version, wantSHA, dir)
	return runner.Archive{}
}

func linkLabArchive(t *testing.T, store *runner.Store, a runner.Archive) {
	t.Helper()
	if err := os.MkdirAll(store.Dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dest := filepath.Join(store.Dir, a.SHA256+".tar.gz")
	if _, err := os.Stat(dest); err == nil {
		return
	}
	if err := os.Link(a.Path, dest); err != nil {
		data, readErr := os.ReadFile(a.Path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if writeErr := os.WriteFile(dest, data, 0o600); writeErr != nil {
			t.Fatal(writeErr)
		}
	}
}

func stageLabPending(t *testing.T, store *runner.Store, a runner.Archive) runner.Archive {
	t.Helper()
	linkLabArchive(t, store, a)
	manifestPath := filepath.Join(store.Dir, "versions.json")
	m := map[string]any{}
	if b, err := os.ReadFile(manifestPath); err == nil {
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatal(err)
		}
	}
	reg := time.Now().UTC().Add(30 * 24 * time.Hour).Truncate(time.Second)
	run := time.Now().UTC().Add(45 * 24 * time.Hour).Truncate(time.Second)
	m["pending"] = map[string]any{
		"version":        a.Version,
		"sha256":         a.SHA256,
		"size":           a.Size,
		"schedule_known": true,
		"register_until": reg,
		"run_until":      run,
	}
	delete(m, "pin")
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(manifestPath, data, 0o600); err != nil {
		t.Fatal(err)
	}
	cand, err := store.Candidate()
	if err != nil || cand.Version != a.Version || cand.SHA256 != a.SHA256 {
		t.Fatalf("staged candidate = %+v, %v; want %s", cand, err, a.Version)
	}
	return cand
}

func diskAllocatedBytes(t *testing.T, path string) int64 {
	t.Helper()
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	return st.Blocks * 512
}

func newLabLogger(t *testing.T) (*slog.Logger, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, nil)), &buf
}

func runDarwinRunnerLab(t *testing.T, layout paths.Layout, records *state.Store, exe, baseline, linuxBaseline, linuxHelper string) {
	vOld := os.Getenv("BIVOUAC_LAB_DARWIN_OLD")
	vNew := os.Getenv("BIVOUAC_LAB_DARWIN_NEW")
	if vOld == "" || vNew == "" {
		t.Skip("BIVOUAC_LAB_DARWIN_OLD and BIVOUAC_LAB_DARWIN_NEW must be set")
	}
	storeDir := filepath.Join(layout.State, "runners", "macos-osx-arm64")
	aOld := stagedArchive(t, storeDir, vOld, os.Getenv("BIVOUAC_LAB_DARWIN_OLD_SHA"))
	aNew := stagedArchive(t, storeDir, vNew, os.Getenv("BIVOUAC_LAB_DARWIN_NEW_SHA"))

	// Drive a real isolated runner.Store alongside live VMs to exercise
	// promotion, active-guest stability across version change, and offline rollback.
	labStore := &runner.Store{Dir: filepath.Join(t.TempDir(), "macos-osx-arm64"), Target: "osx-arm64"}
	candOld := stageLabPending(t, labStore, aOld)

	logger, logs := newLabLogger(t)
	vmStore := vm.Store(layout.VMs)
	cfg := config.VZ{Baseline: baseline, CPU: 2, MemoryGB: 4, HostVMLimit: 2, ForeignSlots: 1}
	p, err := New("macos", cfg, GuestRuntime{OS: "darwin"}, records.ControllerID(), layout.VMs, &local{store: vmStore, exe: exe}, logger)
	if err != nil {
		t.Fatal(err)
	}
	p.SetRecords(records)
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Minute)
	defer cancel()

	// Phase 1: Boot Darwin clone with vOld, verify extraction/permissions/version/isolation,
	// start Runner.Listener with synthetic offline JIT, verify diagnostics & adoption while
	// local store advances to vNew.
	id := "dr" + strconv.FormatInt(time.Now().UnixNano(), 36)
	name := "bivouac-macos-" + id
	if err := records.Put(&state.Instance{ID: id, Provider: "macos", Name: name, Phase: state.PhaseCreating, CreatedAt: time.Now(), CPU: 2, MemoryGB: 4}); err != nil {
		t.Fatal(err)
	}
	cleanupVM := func(prov *Provider, vmID, vmName string) {
		c, done := context.WithTimeout(context.Background(), 2*time.Minute)
		defer done()
		if st, err := prov.Status(c, vmName); err == nil && st.Exists && st.Owned {
			_ = prov.Stop(c, vmName, 15*time.Second)
			if err := prov.Delete(c, vmName); err != nil {
				t.Errorf("cleanup delete %s: %v", vmName, err)
			}
		}
		_ = records.Remove(vmID)
	}
	t.Cleanup(func() { cleanupVM(p, id, name) })

	baseDisk := diskAllocatedBytes(t, filepath.Join(vmStore.Dir(baseline), "disk.img"))
	t0 := time.Now()
	spec := provider.Spec{Name: name, Baseline: baseline, CPU: 2, MemoryMB: 4096, Meta: provider.Metadata{ControllerID: records.ControllerID(), InstanceID: id, CreatedAt: time.Now().UTC().Format(time.RFC3339)}}
	if err := p.Create(ctx, spec); err != nil {
		t.Fatal(err)
	}
	cloneDur := time.Since(t0)

	t1 := time.Now()
	if err := p.Start(ctx, name, io.Discard); err != nil {
		t.Fatal(err)
	}
	oldCtx := runner.WithArchive(ctx, candOld)
	if err := p.WaitReady(oldCtx, name); err != nil {
		t.Fatalf("Darwin WaitReady(%s): %v\nlogs:\n%s", vOld, err, logs.String())
	}
	readyDur := time.Since(t1)
	cloneDisk := diskAllocatedBytes(t, filepath.Join(vmStore.Dir(name), "disk.img"))
	t.Logf("Darwin %s: clone=%s ready=%s base_alloc_mb=%d clone_alloc_mb=%d delta_mb=%d", vOld, cloneDur.Round(time.Millisecond), readyDur.Round(time.Millisecond), baseDisk>>20, cloneDisk>>20, (cloneDisk-baseDisk)>>20)
	if err := labStore.Validated(candOld, nil); err != nil {
		t.Fatalf("promote %s: %v", vOld, err)
	}
	active, err := labStore.Active()
	if err != nil || active.Version != vOld {
		t.Fatalf("Active after promoting %s = %+v, %v", vOld, active, err)
	}

	validateGuestIsolation(t, ctx, p, name)
	runnerDir, err := p.runnerDir(name)
	if err != nil {
		t.Fatal(err)
	}
	managed := runnerDir + "/" + linuxguest.RuntimeDir
	out, err := p.output(ctx, name, []string{"/usr/bin/stat", "-f", "%Lp", managed}, nil)
	if err != nil || strings.TrimSpace(string(out)) != "755" {
		t.Fatalf("Darwin managed dir mode = %q, %v; want 755", strings.TrimSpace(string(out)), err)
	}
	if _, err := p.output(ctx, name, []string{"/bin/test", "!", "-e", runnerDir + "/.bivouac-runner.tar.gz"}, nil); err != nil {
		t.Fatal("temporary archive remained in Darwin guest")
	}
	out, err = p.output(ctx, name, []string{managed + "/bin/Runner.Listener", "--version"}, nil)
	if err != nil || strings.TrimSpace(string(out)) != vOld {
		t.Fatalf("Darwin listener version = %q, %v; want %s", strings.TrimSpace(string(out)), err, vOld)
	}
	// Verify writable runner directory and _work.
	if _, err := p.output(ctx, name, []string{"/bin/mkdir", "-p", managed + "/_work/lab-write"}, nil); err != nil {
		t.Fatalf("managed runner directory not writable: %v", err)
	}
	if _, err := p.output(ctx, name, []string{"/bin/rmdir", managed + "/_work/lab-write"}, nil); err != nil {
		t.Fatal(err)
	}
	hasDockerCLI := false
	if _, err := p.output(ctx, name, []string{"docker", "--version"}, nil); err == nil {
		hasDockerCLI = true
	}
	t.Logf("Darwin guest docker CLI available: %t", hasDockerCLI)

	// Start listener with synthetic offline JIT (unreachable TEST-NET-1 URL; never touches GitHub).
	jit := []byte(base64.StdEncoding.EncodeToString([]byte(`{".runner":"{\"agentId\":1,\"agentName\":\"lab\",\"poolId\":1,\"serverUrl\":\"https://192.0.2.254\",\"workFolder\":\"_work\"}"}`)))
	if err := p.StartRunner(oldCtx, name, jit); err != nil {
		t.Fatalf("Darwin StartRunner: %v", err)
	}
	// Give the listener a moment to start, log into managed _diag, and fail against 192.0.2.254.
	var lastRS provider.RunnerStatus
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		rs, err := p.RunnerStatus(ctx, name)
		if err != nil {
			t.Fatalf("Darwin RunnerStatus: %v", err)
		}
		lastRS = rs
		if rs.State == provider.RunnerExited {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Logf("Darwin synthetic-JIT runner status: %+v", lastRS)
	if lastRS.State == provider.RunnerAbsent {
		t.Fatal("Darwin listener never started")
	}

	// Simulate controller restart (adoption) with a brand-new Provider while active guest runs vOld
	// and verify diagnostics come from bivouac-runtime/_diag without needing runner.FromContext.
	adopted, err := New("macos", cfg, GuestRuntime{OS: "darwin"}, records.ControllerID(), layout.VMs, &local{store: vmStore, exe: exe}, nil)
	if err != nil {
		t.Fatal(err)
	}
	adopted.SetRecords(records)
	if st, err := adopted.Status(ctx, name); err != nil || !st.Exists || !st.Running || !st.Owned {
		t.Fatalf("adopted status: %+v %v", st, err)
	}
	if _, err := adopted.RunnerStatus(ctx, name); err != nil {
		t.Fatalf("adopted RunnerStatus: %v", err)
	}
	// Advance the local runner store to stage vNew while clone #1 is still running vOld.
	candNew := stageLabPending(t, labStore, aNew)
	// Confirm active guest still holds vOld even while versions.json stages vNew.
	out, err = adopted.output(ctx, name, []string{managed + "/bin/Runner.Listener", "--version"}, nil)
	if err != nil || strings.TrimSpace(string(out)) != vOld {
		t.Fatalf("active guest version changed: %q %v", strings.TrimSpace(string(out)), err)
	}
	diagDir := filepath.Join(t.TempDir(), "darwin-diag")
	if err := adopted.CollectDiagnostics(ctx, name, diagDir); err != nil {
		t.Fatalf("adopted CollectDiagnostics: %v", err)
	}
	diagEntries, err := os.ReadDir(filepath.Join(diagDir, "runner", "_diag"))
	if err != nil || len(diagEntries) == 0 {
		t.Fatalf("expected managed runner _diag files, got err=%v count=%d", err, len(diagEntries))
	}
	t.Logf("Darwin adopted diagnostics collected %d file(s) from bivouac-runtime/_diag", len(diagEntries))
	if err := adopted.StopRunner(ctx, name); err != nil {
		t.Fatalf("adopted StopRunner: %v", err)
	}
	t2 := time.Now()
	if err := adopted.Stop(ctx, name, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := adopted.Delete(ctx, name); err != nil {
		t.Fatal(err)
	}
	if err := records.Remove(id); err != nil {
		t.Fatal(err)
	}
	t.Logf("Darwin %s teardown=%s\nstage logs:\n%s", vOld, time.Since(t2).Round(time.Millisecond), logs.String())

	// Phase 2: Container-pair RunnerProbe validating vNew (must NOT clone/boot -engine or relay!).
	if linuxBaseline != "" && linuxHelper != "" {
		pairLogger, pairLogs := newLabLogger(t)
		pairCfg := cfg
		pairCfg.Containers = &config.Containers{Engine: "docker", Baseline: linuxBaseline, CPU: 2, MemoryGB: 2, Helper: linuxHelper}
		pp, err := New("macos", pairCfg, GuestRuntime{OS: "darwin"}, records.ControllerID(), layout.VMs, &local{store: vmStore, exe: exe}, pairLogger)
		if err != nil {
			t.Fatal(err)
		}
		pp.SetRecords(records)
		pp.startRelay = func(ctx context.Context, plan RelayPlan) (Process, error) {
			data, err := json.Marshal(plan)
			if err != nil {
				return nil, err
			}
			return (CLI{Binary: exe}).startInput(ctx, []string{"engine", "relay"}, bytes.NewReader(data), io.Discard)
		}

		probeID := "pr" + strconv.FormatInt(time.Now().UnixNano(), 36)
		probeName := "bivouac-macos-" + probeID
		if err := records.Put(&state.Instance{ID: probeID, Provider: "macos", Name: probeName, RunnerProbe: true, Phase: state.PhaseCreating, CreatedAt: time.Now(), CPU: 2, MemoryGB: 4}); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { cleanupVM(pp, probeID, probeName) })

		pt0 := time.Now()
		probeSpec := provider.Spec{Name: probeName, Baseline: baseline, CPU: 2, MemoryMB: 4096, Meta: provider.Metadata{ControllerID: records.ControllerID(), InstanceID: probeID, CreatedAt: time.Now().UTC().Format(time.RFC3339)}}
		if err := pp.Create(ctx, probeSpec); err != nil {
			t.Fatalf("container-pair probe Create: %v", err)
		}
		if _, err := os.Stat(vmStore.Dir(probeName + "-engine")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("container-pair probe unexpectedly created engine VM: %v", err)
		}
		pt1 := time.Now()
		if err := pp.Start(ctx, probeName, io.Discard); err != nil {
			t.Fatalf("container-pair probe Start: %v", err)
		}
		newCtx := runner.WithArchive(ctx, candNew)
		if err := pp.WaitReady(newCtx, probeName); err != nil {
			t.Fatalf("container-pair probe WaitReady(%s): %v\nlogs:\n%s", vNew, err, pairLogs.String())
		}
		if err := labStore.Validated(candNew, nil); err != nil {
			t.Fatalf("promote %s after probe: %v", vNew, err)
		}
		if active, err := labStore.Active(); err != nil || active.Version != vNew {
			t.Fatalf("Active after probe = %+v, %v; want %s", active, err, vNew)
		}
		// Offline rollback back to vOld (no network required).
		if err := labStore.Rollback(); err != nil {
			t.Fatalf("offline Rollback: %v", err)
		}
		if active, err := labStore.Active(); err != nil || active.Version != vOld {
			t.Fatalf("Active after rollback = %+v, %v; want %s", active, err, vOld)
		}
		if status, _, err := labStore.Health(); err != nil || !strings.Contains(status, "pinned "+vOld) {
			t.Fatalf("status after rollback = %q, %v; want pinned %s", status, err, vOld)
		}
		// Unpin back to automatic by staging vNew again and promoting, and check Collect preserves in-use digests.
		candUnpin := stageLabPending(t, labStore, aNew)
		if err := labStore.Validated(candUnpin, nil); err != nil {
			t.Fatalf("re-promote %s after rollback: %v", vNew, err)
		}
		if err := labStore.Collect(aOld.SHA256); err != nil {
			t.Fatalf("Collect: %v", err)
		}
		t.Logf("Darwin store transitions verified: %s -> %s -> offline rollback %s -> re-promote %s", vOld, vNew, vOld, vNew)
		out, err = pp.output(ctx, probeName, []string{managed + "/bin/Runner.Listener", "--version"}, nil)
		if err != nil || strings.TrimSpace(string(out)) != vNew {
			t.Fatalf("probe listener version = %q, %v; want %s", strings.TrimSpace(string(out)), err, vNew)
		}
		if err := pp.StartRunner(newCtx, probeName, jit); !errors.Is(err, provider.ErrNotOwned) {
			t.Fatalf("container-pair probe allowed StartRunner: %v", err)
		}
		pt2 := time.Now()
		if err := pp.Stop(ctx, probeName, 30*time.Second); err != nil {
			t.Fatal(err)
		}
		if err := pp.Delete(ctx, probeName); err != nil {
			t.Fatal(err)
		}
		if err := records.Remove(probeID); err != nil {
			t.Fatal(err)
		}
		t.Logf("Darwin container-pair RunnerProbe (%s): clone=%s ready=%s teardown=%s (no engine VM created)\nstage logs:\n%s",
			vNew, pt1.Sub(pt0).Round(time.Millisecond), pt2.Sub(pt1).Round(time.Millisecond), time.Since(pt2).Round(time.Millisecond), pairLogs.String())

		// Phase 3: Full container pair with real vNew archive (when macOS baseline has docker CLI).
		if hasDockerCLI {
			fullID := "cp" + strconv.FormatInt(time.Now().UnixNano(), 36)
			fullName := "bivouac-macos-" + fullID
			if err := records.Put(&state.Instance{ID: fullID, Provider: "macos", Name: fullName, EngineName: fullName + "-engine", ContainerEngine: "docker", Phase: state.PhaseCreating, CreatedAt: time.Now(), CPU: 4, MemoryGB: 6}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { cleanupVM(pp, fullID, fullName) })
			ft0 := time.Now()
			fullSpec := provider.Spec{Name: fullName, Baseline: baseline, CPU: 2, MemoryMB: 4096, Meta: provider.Metadata{ControllerID: records.ControllerID(), InstanceID: fullID, CreatedAt: time.Now().UTC().Format(time.RFC3339)}}
			if err := pp.Create(ctx, fullSpec); err != nil {
				t.Fatalf("container-pair Create: %v", err)
			}
			ft1 := time.Now()
			if err := pp.Start(ctx, fullName, io.Discard); err != nil {
				t.Fatalf("container-pair Start: %v", err)
			}
			if err := pp.WaitReady(newCtx, fullName); err != nil {
				t.Fatalf("container-pair WaitReady(%s): %v", vNew, err)
			}
			out, err = pp.output(ctx, fullName, []string{"/bin/sh", "-c", "DOCKER_HOST=unix:///tmp/bivouac-container/api.sock docker version --format '{{.Server.Os}}'"}, nil)
			if err != nil || strings.TrimSpace(string(out)) != "linux" {
				t.Fatalf("container-pair docker version = %q, %v; want linux", strings.TrimSpace(string(out)), err)
			}
			ft2 := time.Now()
			if err := pp.Stop(ctx, fullName, 30*time.Second); err != nil {
				t.Fatal(err)
			}
			if err := pp.Delete(ctx, fullName); err != nil {
				t.Fatal(err)
			}
			if err := records.Remove(fullID); err != nil {
				t.Fatal(err)
			}
			t.Logf("Darwin full container-pair (%s): clone=%s ready=%s teardown=%s", vNew, ft1.Sub(ft0).Round(time.Millisecond), ft2.Sub(ft1).Round(time.Millisecond), time.Since(ft2).Round(time.Millisecond))
		}
	}
}

func runLinuxOldHelperLab(t *testing.T, layout paths.Layout, records *state.Store, exe, oldBaseline, oldHelper string) {
	vNew := os.Getenv("BIVOUAC_LAB_LINUX_VER")
	if vNew == "" {
		t.Skip("BIVOUAC_LAB_LINUX_VER not set")
	}
	a := stagedArchive(t, filepath.Join(layout.State, "runners", "linux-linux-arm64"), vNew, os.Getenv("BIVOUAC_LAB_LINUX_SHA"))
	oldStore := &runner.Store{Dir: filepath.Join(t.TempDir(), "linux-old-helper"), Target: "linux-arm64"}
	cand := stageLabPending(t, oldStore, a)
	vmStore := vm.Store(layout.VMs)
	cfg := config.VZ{GuestOS: "linux", Baseline: oldBaseline, Helper: oldHelper, CPU: 2, MemoryGB: 4}
	p, err := New("linux", cfg, GuestRuntime{OS: "linux", Helper: oldHelper}, records.ControllerID(), layout.VMs, &local{store: vmStore, exe: exe}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p.SetRecords(records)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()

	id := "lo" + strconv.FormatInt(time.Now().UnixNano(), 36)
	name := "bivouac-linux-" + id
	if err := records.Put(&state.Instance{ID: id, Provider: "linux", Name: name, Phase: state.PhaseCreating, CreatedAt: time.Now(), CPU: 2, MemoryGB: 4}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c, done := context.WithTimeout(context.Background(), time.Minute)
		defer done()
		if st, err := p.Status(c, name); err == nil && st.Exists && st.Owned {
			_ = p.Stop(c, name, 10*time.Second)
			_ = p.Delete(c, name)
		}
		_ = records.Remove(id)
	})
	spec := provider.Spec{Name: name, Baseline: oldBaseline, CPU: 2, MemoryMB: 4096, Meta: provider.Metadata{ControllerID: records.ControllerID(), InstanceID: id}}
	if err := p.Create(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if err := p.Start(ctx, name, io.Discard); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	err = p.WaitReady(runner.WithArchive(ctx, cand), name)
	if !errors.As(err, &runner.IncompatibleHelper{}) {
		t.Fatalf("old Linux helper returned %v, want IncompatibleHelper", err)
	}
	if valErr := oldStore.Validated(cand, err); valErr != nil {
		t.Fatalf("store.Validated(IncompatibleHelper): %v", valErr)
	}
	if next, candErr := oldStore.Candidate(); candErr != nil || next.Version != "" {
		t.Fatalf("store kept retrying incompatible helper: %+v, %v", next, candErr)
	}
	if status, warn, hErr := oldStore.Health(); hErr != nil || !warn || !strings.Contains(status, "Linux guest helper") {
		t.Fatalf("store health after incompatible helper = %q warn=%t err=%v", status, warn, hErr)
	}
	t.Logf("Linux pre-PR-92 helper rejected fast in %s (NeedsHelper set): %v", time.Since(t0).Round(time.Millisecond), err)
	if err := p.Stop(ctx, name, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := p.Delete(ctx, name); err != nil {
		t.Fatal(err)
	}
	if err := records.Remove(id); err != nil {
		t.Fatal(err)
	}
}

func runLinuxRunnerLab(t *testing.T, layout paths.Layout, records *state.Store, exe, baseline, helper string) {
	vNew := os.Getenv("BIVOUAC_LAB_LINUX_VER")
	if vNew == "" {
		t.Skip("BIVOUAC_LAB_LINUX_VER not set")
	}
	a := stagedArchive(t, filepath.Join(layout.State, "runners", "linux-linux-arm64"), vNew, os.Getenv("BIVOUAC_LAB_LINUX_SHA"))
	logger, logs := newLabLogger(t)
	vmStore := vm.Store(layout.VMs)
	cfg := config.VZ{GuestOS: "linux", Baseline: baseline, Helper: helper, CPU: 2, MemoryGB: 4}
	p, err := New("linux", cfg, GuestRuntime{OS: "linux", Helper: helper}, records.ControllerID(), layout.VMs, &local{store: vmStore, exe: exe}, logger)
	if err != nil {
		t.Fatal(err)
	}
	p.SetRecords(records)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()

	id := "lr" + strconv.FormatInt(time.Now().UnixNano(), 36)
	name := "bivouac-linux-" + id
	if err := records.Put(&state.Instance{ID: id, Provider: "linux", Name: name, Phase: state.PhaseCreating, CreatedAt: time.Now(), CPU: 2, MemoryGB: 4}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		c, done := context.WithTimeout(context.Background(), time.Minute)
		defer done()
		if st, err := p.Status(c, name); err == nil && st.Exists && st.Owned {
			_ = p.Stop(c, name, 10*time.Second)
			_ = p.Delete(c, name)
		}
		_ = records.Remove(id)
	})

	baseDisk := diskAllocatedBytes(t, filepath.Join(vmStore.Dir(baseline), "disk.img"))
	t0 := time.Now()
	spec := provider.Spec{Name: name, Baseline: baseline, CPU: 2, MemoryMB: 4096, Meta: provider.Metadata{ControllerID: records.ControllerID(), InstanceID: id}}
	if err := p.Create(ctx, spec); err != nil {
		t.Fatal(err)
	}
	cloneDur := time.Since(t0)
	t1 := time.Now()
	if err := p.Start(ctx, name, io.Discard); err != nil {
		t.Fatal(err)
	}
	rCtx := runner.WithArchive(ctx, a)
	if err := p.WaitReady(rCtx, name); err != nil {
		t.Fatalf("Linux WaitReady(%s): %v\nlogs:\n%s", vNew, err, logs.String())
	}
	readyDur := time.Since(t1)
	cloneDisk := diskAllocatedBytes(t, filepath.Join(vmStore.Dir(name), "disk.img"))
	t.Logf("Linux %s: clone=%s ready=%s base_alloc_mb=%d clone_alloc_mb=%d delta_mb=%d", vNew, cloneDur.Round(time.Millisecond), readyDur.Round(time.Millisecond), baseDisk>>20, cloneDisk>>20, (cloneDisk-baseDisk)>>20)

	// Verify 0755 permissions, cross-UID traversal, version, writable _work, and isolation.
	out, err := p.output(ctx, name, []string{"/usr/bin/stat", "-c", "%a", linuxguest.ManagedRunnerDir}, nil)
	if err != nil || strings.TrimSpace(string(out)) != "755" {
		t.Fatalf("Linux managed dir mode = %q, %v; want 755", strings.TrimSpace(string(out)), err)
	}
	if _, err := p.output(ctx, name, []string{"/usr/bin/sudo", "-n", "-u", "nobody", "/usr/bin/test", "-x", linuxguest.ManagedRunnerDir}, nil); err != nil {
		t.Fatalf("non-runner UID could not traverse %s: %v", linuxguest.ManagedRunnerDir, err)
	}
	out, err = p.output(ctx, name, []string{linuxguest.ManagedRunnerDir + "/bin/Runner.Listener", "--version"}, nil)
	if err != nil || strings.TrimSpace(string(out)) != vNew {
		t.Fatalf("Linux listener version = %q, %v; want %s", strings.TrimSpace(string(out)), err, vNew)
	}
	if _, err := p.output(ctx, name, []string{"/usr/bin/mkdir", "-p", linuxguest.ManagedRunnerDir + "/_work/lab-write"}, nil); err != nil {
		t.Fatalf("Linux managed runner dir not writable: %v", err)
	}
	if _, err := p.output(ctx, name, []string{"/usr/bin/rmdir", linuxguest.ManagedRunnerDir + "/_work/lab-write"}, nil); err != nil {
		t.Fatal(err)
	}
	validateLinuxNetwork(t, ctx, p, name)

	// Start listener with synthetic offline JIT, adopt via new Provider, verify managed _diag.
	jit := []byte(base64.StdEncoding.EncodeToString([]byte(`{".runner":"{\"agentId\":1,\"agentName\":\"lab\",\"poolId\":1,\"serverUrl\":\"https://192.0.2.254\",\"workFolder\":\"_work\"}"}`)))
	if err := p.StartRunner(rCtx, name, jit); err != nil {
		t.Fatalf("Linux StartRunner: %v", err)
	}
	var lastRS provider.RunnerStatus
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		rs, err := p.RunnerStatus(ctx, name)
		if err != nil {
			t.Fatalf("Linux RunnerStatus: %v", err)
		}
		lastRS = rs
		if rs.State == provider.RunnerExited {
			break
		}
		time.Sleep(500 * time.Millisecond)
	}
	t.Logf("Linux synthetic-JIT runner status: %+v", lastRS)
	if lastRS.State == provider.RunnerAbsent {
		t.Fatal("Linux listener never started")
	}

	adopted, err := New("linux", cfg, GuestRuntime{OS: "linux", Helper: helper}, records.ControllerID(), layout.VMs, &local{store: vmStore, exe: exe}, nil)
	if err != nil {
		t.Fatal(err)
	}
	adopted.SetRecords(records)
	if st, err := adopted.Status(ctx, name); err != nil || !st.Exists || !st.Running || !st.Owned {
		t.Fatalf("Linux adopted status: %+v %v", st, err)
	}
	diagDir := filepath.Join(t.TempDir(), "linux-diag")
	if err := adopted.CollectDiagnostics(ctx, name, diagDir); err != nil {
		t.Fatalf("Linux adopted CollectDiagnostics: %v", err)
	}
	diagEntries, err := os.ReadDir(filepath.Join(diagDir, "_diag"))
	if err != nil || len(diagEntries) == 0 {
		t.Fatalf("expected Linux managed _diag files, got err=%v count=%d", err, len(diagEntries))
	}
	t.Logf("Linux adopted diagnostics collected %d file(s) from %s/_diag", len(diagEntries), linuxguest.ManagedRunnerDir)
	t2 := time.Now()
	if err := adopted.Stop(ctx, name, 15*time.Second); err != nil {
		t.Fatal(err)
	}
	if err := adopted.Delete(ctx, name); err != nil {
		t.Fatal(err)
	}
	if err := records.Remove(id); err != nil {
		t.Fatal(err)
	}
	t.Logf("Linux %s teardown=%s\nstage logs:\n%s", vNew, time.Since(t2).Round(time.Millisecond), logs.String())
}
