//go:build darwin && arm64

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/provider/vz"
	"github.com/GomerPiles/bivouac/internal/runner"
	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/GomerPiles/bivouac/internal/vm"
)

func TestMacOSWizardFlags(t *testing.T) {
	var out bytes.Buffer
	if err := setupCmd(t.Context(), []string{"--help"}, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "-runners") || !strings.Contains(out.String(), "-export-pool") {
		t.Fatalf("unexpected help output:\n%s", out.String())
	}
	for _, bad := range [][]string{
		{"--runners", "solaris"},
		{"--accept-jobs"},
		{"--start-at-login"},
		{"--export-pool", "a.toml", "--plan"},
		{"--check-macos", "--linux-baseline", "x"},
		{"--check-linux", "--macos-baseline", "x"},
		{"--plan", "--save"},
		{"--unknown-secret-value=supersecret"},
	} {
		out.Reset()
		_, err := parseMacOSWizard(bad, strings.NewReader(""), &out)
		if err == nil {
			t.Errorf("accepted invalid flags %v", bad)
		}
		if err != nil && strings.Contains(err.Error(), "supersecret") {
			t.Errorf("error echoed flag value: %v", err)
		}
	}
}

func TestInteractiveNewPoolAndCrossOSPoolReuse(t *testing.T) {
	// First-host interactive pool creation for macOS + Linux ARM64.
	input := strings.Join([]string{
		"https://github.com/example-org",
		"Iv23liExample",
		"1234567",
		"", // default runner group
		"", // default macOS labels
		"", // default Linux ARM64 labels
	}, "\n") + "\n"
	var out bytes.Buffer
	w, err := parseMacOSWizard(nil, strings.NewReader(input), &out)
	if err != nil {
		t.Fatal(err)
	}
	p, err := w.promptNewPool(false, false, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if p.URL != "https://github.com/example-org" || p.AppClientID != "Iv23liExample" || p.AppInstallationID != 1234567 || p.RunnerGroup != "Default" {
		t.Fatalf("unexpected pool metadata: %+v", p)
	}
	if !reflect.DeepEqual(p.MacOSLabels, setup.DefaultMacOSLabels()) || !reflect.DeepEqual(p.LinuxARM64Labels, setup.DefaultLinuxARM64Labels()) {
		t.Fatalf("unexpected default labels: %+v", p)
	}

	// Reusing a Windows-only pool.toml on macOS:
	winPool := setup.Pool{
		URL: "https://github.com/example-org", AppClientID: "Iv23liExample", AppInstallationID: 42, RunnerGroup: "Default",
		WindowsLabels: setup.DefaultWindowsLabels(), LinuxLabels: setup.DefaultLinuxLabels(),
	}
	// Non-interactive without label flags fails clearly.
	wNI, err := parseMacOSWizard([]string{"--non-interactive", "--pool", "pool.toml"}, nil, &out)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wNI.resolveMacOSPool("pool.toml", winPool, true, true); err == nil {
		t.Fatal("non-interactive accepted Windows-only pool without macOS labels")
	}
	// Non-interactive with --macos-labels and --linux-labels succeeds cleanly.
	wOverrides, err := parseMacOSWizard([]string{"--non-interactive", "--pool", "pool.toml", "--macos-labels", "self-hosted,macOS,ARM64", "--linux-labels", "self-hosted,Linux,ARM64"}, nil, &out)
	if err != nil {
		t.Fatal(err)
	}
	combined, err := wOverrides.resolveMacOSPool("pool.toml", winPool, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(combined.WindowsLabels) == 0 || len(combined.MacOSLabels) == 0 || len(combined.LinuxARM64Labels) == 0 {
		t.Fatalf("expected combined cross-OS pool, got %+v", combined)
	}
}

func TestMacOSResumeAndExportPool(t *testing.T) {
	home := t.TempDir()
	t.Setenv("BIVOUAC_HOME", home)
	l, err := paths.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureMacOSSetupHome(l); err != nil {
		t.Fatal(err)
	}
	s, err := setup.SizeMacOS(hostinfo.Info{CPUs: 10, MemoryBytes: 32 << 30}, setup.MacOSOptions{EnableMacOS: true, EnableLinux: true})
	if err != nil {
		t.Fatal(err)
	}
	p := setup.Pool{
		URL: "https://github.com/example-org", AppClientID: "Iv23liExample", AppInstallationID: 42, RunnerGroup: "Default",
		MacOSLabels: setup.DefaultMacOSLabels(), LinuxARM64Labels: setup.DefaultLinuxARM64Labels(),
	}
	data, err := s.Config(p, "0123456789abcdef",
		&config.VZ{Baseline: "ci-macos"},
		&config.VZ{Baseline: "ubuntu-24.04-arm64-vz-runner", Helper: "/opt/bivouac/bivouac-linux-arm64"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := publishNew(l.Config, data); err != nil {
		t.Fatal(err)
	}
	if err := writeSetupReceipt(l, data); err != nil {
		t.Fatal(err)
	}
	// Resume with a superset unified pool containing Windows + macOS labels must match.
	superset := p
	superset.WindowsLabels = setup.DefaultWindowsLabels()
	superset.LinuxLabels = setup.DefaultLinuxLabels()
	resumed, err := resumeSetup(l, &superset)
	if err != nil || resumed == nil {
		t.Fatalf("resumeSetup(superset) = %v, %v", resumed, err)
	}
	// Resume refuses modified macOS labels.
	changed := superset
	changed.MacOSLabels = []string{"other-mac"}
	if c, err := resumeSetup(l, &changed); err == nil || c != nil {
		t.Fatal("resumeSetup accepted mismatched macOS labels")
	}
	// Export pool writes a clean pool.toml without credentials.
	exportPath := filepath.Join(t.TempDir(), "pool.toml")
	var out bytes.Buffer
	if err := setupCmd(t.Context(), []string{"--export-pool", exportPath}, nil, &out); err != nil {
		t.Fatal(err)
	}
	exported, err := readPool(exportPath)
	if err != nil || !reflect.DeepEqual(exported, p) {
		t.Fatalf("exported pool = %+v, %v; want %+v", exported, err, p)
	}
	// Running daemon blocks resume.
	lock, err := (control.Files{Dir: l.State}).Acquire()
	if err != nil {
		t.Fatal(err)
	}
	c, err := resumeSetup(l, nil)
	_ = lock.Release()
	if err == nil || c != nil {
		t.Fatal("resumeSetup allowed running daemon")
	}
}

func TestFreshHomeAllowsUnixControlLocks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("BIVOUAC_HOME", home)
	l, err := paths.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Ensure(); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"daemon.lock", "command.lock", "force.lock"} {
		if err := os.WriteFile(filepath.Join(l.State, name), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := freshHome(l); err != nil {
		t.Fatalf("freshHome rejected control lock files: %v", err)
	}
	if err := os.WriteFile(filepath.Join(l.State, "instances.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := freshHome(l); err == nil {
		t.Fatal("freshHome accepted existing instances.json")
	}
	var out bytes.Buffer
	w, err := parseMacOSWizard(nil, strings.NewReader("\n"), &out)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := w.confirm("", "Accept default yes?", true); err != nil || !ok {
		t.Fatalf("confirm defaultYes=true = %v, %v", ok, err)
	}
	// On macOS, a VZ baseline directory named "linux" must not trip Windows' Crosvm freshHome guard.
	home2 := t.TempDir()
	t.Setenv("BIVOUAC_HOME", home2)
	l2, err := paths.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(l2.VMs, "linux"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := freshHome(l2); err != nil {
		t.Fatalf("freshHome rejected macOS baseline named linux: %v", err)
	}
}

func TestNewPoolAppliesExplicitLabelFlags(t *testing.T) {
	// User chooses "new" while passing explicit --macos-labels and --linux-labels;
	// promptNewPool must apply them without prompting again or discarding them.
	input := strings.Join([]string{
		"new",
		"https://github.com/example-org",
		"Iv23liExample",
		"4242",
		"Default",
	}, "\n") + "\n"
	var out bytes.Buffer
	w, err := parseMacOSWizard([]string{"--macos-labels", "self-hosted,custom-mac", "--linux-labels", "self-hosted,custom-linux"}, strings.NewReader(input), &out)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := w.resolveMacOSPool("", setup.Pool{}, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(pool.MacOSLabels, []string{"self-hosted", "custom-mac"}) ||
		!reflect.DeepEqual(pool.LinuxARM64Labels, []string{"self-hosted", "custom-linux"}) {
		t.Fatalf("explicit label flags ignored on new pool: %+v", pool)
	}
}

// writeMinimalARM64ELF creates a minimal valid static Linux/arm64 ELF file for
// helper staging unit tests.
func writeMinimalARM64ELF(t *testing.T, path string, trailer []byte) {
	t.Helper()
	var buf bytes.Buffer
	// 64-byte ELF64 header: magic, 64-bit, little-endian, v1, ET_EXEC, EM_AARCH64, e_ehsize=64.
	hdr := make([]byte, 64)
	copy(hdr[0:4], []byte{0x7f, 'E', 'L', 'F'})
	hdr[4] = 2                                     // ELFCLASS64
	hdr[5] = 1                                     // ELFDATA2LSB
	hdr[6] = 1                                     // EV_CURRENT
	binary.LittleEndian.PutUint16(hdr[16:18], 2)   // ET_EXEC
	binary.LittleEndian.PutUint16(hdr[18:20], 183) // EM_AARCH64
	binary.LittleEndian.PutUint32(hdr[20:24], 1)   // EV_CURRENT
	binary.LittleEndian.PutUint16(hdr[52:54], 64)  // e_ehsize
	buf.Write(hdr)
	buf.Write(trailer)
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestStageLinuxHelperContentAddressedAndPrechecks(t *testing.T) {
	home := t.TempDir()
	t.Setenv("BIVOUAC_HOME", home)
	l, err := paths.Resolve()
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureMacOSSetupHome(l); err != nil {
		t.Fatal(err)
	}
	srcA := filepath.Join(t.TempDir(), "helper-a")
	srcB := filepath.Join(t.TempDir(), "helper-b")
	writeMinimalARM64ELF(t, srcA, []byte("version-a"))
	writeMinimalARM64ELF(t, srcB, []byte("version-b"))

	dstA, err := stageLinuxHelper(l, srcA)
	if err != nil {
		t.Fatal(err)
	}
	dstB, err := stageLinuxHelper(l, srcB)
	if err != nil {
		t.Fatal(err)
	}
	if dstA == dstB {
		t.Fatalf("distinct helpers collided at %s", dstA)
	}
	dataA, err := os.ReadFile(dstA)
	if err != nil || !bytes.HasSuffix(dataA, []byte("version-a")) {
		t.Fatalf("staging helper B modified helper A: %v", err)
	}

	// With daemon lock held or insufficient disk space, prepareLinuxARM64Baseline
	// must fail before staging any new helper binary.
	srcC := filepath.Join(t.TempDir(), "helper-c")
	writeMinimalARM64ELF(t, srcC, []byte("version-c"))
	binDir := filepath.Join(filepath.Dir(l.State), "bin")
	beforeEntries, _ := os.ReadDir(binDir)

	var out bytes.Buffer
	w, err := parseMacOSWizard([]string{"--non-interactive", "--linux-helper", srcC}, nil, &out)
	if err != nil {
		t.Fatal(err)
	}
	lock, err := (control.Files{Dir: l.State}).Acquire()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _, err = w.prepareLinuxARM64Baseline(t.Context(), l, "/usr/local/bin/bivouac", setup.MacOSReport{FreeBytes: 80 << 30}, setup.MacOSSizing{LinuxCPU: 2, LinuxMemoryGB: 4}, "")
	_ = lock.Release()
	if !errors.Is(err, control.ErrAlreadyRunning) {
		t.Fatalf("expected ErrAlreadyRunning when daemon locked, got %v", err)
	}
	// Insufficient disk space must also fail before staging helper C.
	if _, _, _, err := w.prepareLinuxARM64Baseline(t.Context(), l, "/usr/local/bin/bivouac", setup.MacOSReport{FreeBytes: 4 << 30}, setup.MacOSSizing{LinuxCPU: 2, LinuxMemoryGB: 4}, ""); err == nil {
		t.Fatal("expected disk-space failure")
	}
	afterEntries, _ := os.ReadDir(binDir)
	if len(afterEntries) != len(beforeEntries) {
		t.Fatalf("failed precheck staged helper files: before=%d after=%d", len(beforeEntries), len(afterEntries))
	}
}

type fakeSetupProcess struct {
	done chan struct{}
}

func (p *fakeSetupProcess) PID() int              { return 1234 }
func (p *fakeSetupProcess) Done() <-chan struct{} { return p.done }
func (p *fakeSetupProcess) Err() error            { return nil }
func (p *fakeSetupProcess) Kill() error           { return nil }

type fakeSetupVZRuntime struct {
	store          vm.Store
	running        map[string]bool
	procs          map[string]*fakeSetupProcess
	listenerOutput string
	listenerErr    error
	deleteErr      error
	hasSudo        bool
}

func (f *fakeSetupVZRuntime) Clone(_ context.Context, baseline, name string, _ vm.CloneOptions) error {
	m, err := vm.ReadManifest(f.store.Dir(baseline))
	if err != nil {
		return err
	}
	dst := f.store.Dir(name)
	if err := os.MkdirAll(dst, 0o700); err != nil {
		return err
	}
	return vm.WriteManifest(dst, m)
}

func (f *fakeSetupVZRuntime) Start(_ context.Context, name string, _ vz.Launch, _ io.Writer) (vz.Process, error) {
	f.running[name] = true
	if f.procs == nil {
		f.procs = map[string]*fakeSetupProcess{}
	}
	proc := &fakeSetupProcess{done: make(chan struct{})}
	f.procs[name] = proc
	return proc, nil
}

func (f *fakeSetupVZRuntime) Stop(_ context.Context, name string, _ time.Duration) error {
	f.running[name] = false
	if proc, ok := f.procs[name]; ok {
		select {
		case <-proc.done:
		default:
			close(proc.done)
		}
	}
	return nil
}

func (f *fakeSetupVZRuntime) Delete(_ context.Context, name string) error {
	if f.deleteErr != nil {
		return f.deleteErr
	}
	delete(f.running, name)
	return os.RemoveAll(f.store.Dir(name))
}

func (f *fakeSetupVZRuntime) List(context.Context) ([]vm.Entry, error) {
	entries, err := os.ReadDir(string(f.store))
	if err != nil {
		return nil, err
	}
	var out []vm.Entry
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			out = append(out, vm.Entry{Name: e.Name(), Running: f.running[e.Name()]})
		}
	}
	return out, nil
}

func (f *fakeSetupVZRuntime) Exec(_ context.Context, _ string, argv []string, _ io.Reader, stdout io.Writer) error {
	switch {
	case len(argv) >= 2 && argv[1] == "session":
		_, _ = io.WriteString(stdout, "Aqua\n")
		return nil
	case len(argv) >= 1 && strings.HasSuffix(argv[0], "Runner.Listener"):
		if f.listenerErr != nil {
			return f.listenerErr
		}
		_, _ = io.WriteString(stdout, f.listenerOutput)
		return nil
	case len(argv) >= 1 && argv[0] == "/usr/bin/sudo":
		if f.hasSudo {
			return nil
		}
		return errors.New("sudo denied")
	default:
		return nil
	}
}

func (f *fakeSetupVZRuntime) Duplex(context.Context, string, []string) (net.Conn, error) {
	return nil, errors.New("unused")
}

func (f *fakeSetupVZRuntime) CacheListeners(string) (net.Listener, net.Listener, error) {
	return nil, nil, errors.New("unused")
}

func (f *fakeSetupVZRuntime) ProveIsolation(string, string) error { return nil }

func writeFakeMacOSBaseline(t *testing.T, store vm.Store, name string) {
	t.Helper()
	dir := store.Dir(name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	m := vm.Manifest{
		Version:   vm.ManifestVersion,
		OS:        "darwin",
		Arch:      "arm64",
		CPU:       2,
		MemoryMiB: 4096,
		MAC:       "12:34:56:78:9a:bc",
		MacOS:     &vm.MacOSPlatform{HardwareModel: []byte{1}, MachineID: []byte{2}},
		Guest:     vm.Guest{AgentVersion: 1, RunnerDir: "/Users/admin/actions-runner"},
	}
	if err := vm.WriteManifest(dir, m); err != nil {
		t.Fatal(err)
	}
}

func TestProbeVZBaselineRunnerVerificationCleanupAndFreshState(t *testing.T) {
	// 1. Download failure with missing preinstalled Runner.Listener MUST fail validation.
	t.Run("missing-preinstalled-runner-fails", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("BIVOUAC_HOME", home)
		l, err := paths.Resolve()
		if err != nil {
			t.Fatal(err)
		}
		writeFakeMacOSBaseline(t, vm.Store(l.VMs), "ci-macos")
		rt := &fakeSetupVZRuntime{
			store:       vm.Store(l.VMs),
			running:     map[string]bool{},
			listenerErr: errors.New("no such file or directory"),
		}
		var out bytes.Buffer
		w, _ := parseMacOSWizard([]string{"--non-interactive"}, nil, &out)
		_, _, err = w.probeVZBaseline(t.Context(), probeOptions{
			layout:    l,
			vmsDir:    l.VMs,
			guestType: "macos",
			baseline:  "ci-macos",
			cpu:       2,
			memGB:     4,
			runtime:   rt,
			fetchRunner: func(context.Context, string, runner.Target, io.Writer) (runner.Archive, error) {
				return runner.Archive{}, errors.New("offline")
			},
		})
		if err == nil || !strings.Contains(err.Error(), "preinstalled runner") {
			t.Fatalf("expected missing preinstalled runner error, got %v", err)
		}
		if err := freshHome(l); err != nil {
			t.Fatalf("failed probe left dirty state: %v", err)
		}
	})

	// 2. Download failure WITH working preinstalled Runner.Listener succeeds and detects sudo.
	t.Run("valid-preinstalled-runner-and-sudo", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("BIVOUAC_HOME", home)
		l, err := paths.Resolve()
		if err != nil {
			t.Fatal(err)
		}
		writeFakeMacOSBaseline(t, vm.Store(l.VMs), "ci-macos")
		rt := &fakeSetupVZRuntime{
			store:          vm.Store(l.VMs),
			running:        map[string]bool{},
			listenerOutput: "2.339.1\n",
			hasSudo:        true,
		}
		var out bytes.Buffer
		w, _ := parseMacOSWizard([]string{"--non-interactive"}, nil, &out)
		_, hasSudo, err := w.probeVZBaseline(t.Context(), probeOptions{
			layout:     l,
			vmsDir:     l.VMs,
			guestType:  "macos",
			baseline:   "ci-macos",
			cpu:        2,
			memGB:      4,
			detectSudo: true,
			runtime:    rt,
			fetchRunner: func(context.Context, string, runner.Target, io.Writer) (runner.Archive, error) {
				return runner.Archive{}, errors.New("offline")
			},
		})
		if err != nil || !hasSudo {
			t.Fatalf("probe = hasSudo:%v err:%v; want true, nil", hasSudo, err)
		}
		if err := freshHome(l); err != nil {
			t.Fatalf("clean probe left dirty state: %v", err)
		}
	})

	// 3. Interrupted runner download happens BEFORE state.Open, leaving freshHome clean.
	t.Run("interrupted-download-leaves-no-instances-json", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("BIVOUAC_HOME", home)
		l, err := paths.Resolve()
		if err != nil {
			t.Fatal(err)
		}
		writeFakeMacOSBaseline(t, vm.Store(l.VMs), "ci-macos")
		ctx, cancel := context.WithCancel(t.Context())
		var out bytes.Buffer
		w, _ := parseMacOSWizard([]string{"--non-interactive"}, nil, &out)
		_, _, err = w.probeVZBaseline(ctx, probeOptions{
			layout:    l,
			vmsDir:    l.VMs,
			guestType: "macos",
			baseline:  "ci-macos",
			cpu:       2,
			memGB:     4,
			runtime:   &fakeSetupVZRuntime{store: vm.Store(l.VMs), running: map[string]bool{}},
			fetchRunner: func(_ context.Context, _ string, _ runner.Target, _ io.Writer) (runner.Archive, error) {
				// Confirm instances.json does not exist yet while downloading.
				if _, statErr := os.Stat(filepath.Join(l.State, "instances.json")); !errors.Is(statErr, os.ErrNotExist) {
					t.Errorf("instances.json existed during runner download: %v", statErr)
				}
				cancel()
				return runner.Archive{}, context.Canceled
			},
		})
		if err == nil {
			t.Fatal("expected failure after cancelled context")
		}
		if err := freshHome(l); err != nil {
			t.Fatalf("interrupted download blocked retry: %v", err)
		}
	})

	// 4. Probe cleanup failure is propagated, never swallowed.
	t.Run("cleanup-failure-propagated", func(t *testing.T) {
		home := t.TempDir()
		t.Setenv("BIVOUAC_HOME", home)
		l, err := paths.Resolve()
		if err != nil {
			t.Fatal(err)
		}
		writeFakeMacOSBaseline(t, vm.Store(l.VMs), "ci-macos")
		rt := &fakeSetupVZRuntime{
			store:          vm.Store(l.VMs),
			running:        map[string]bool{},
			listenerOutput: "2.339.1\n",
			deleteErr:      errors.New("disk busy"),
		}
		var out bytes.Buffer
		w, _ := parseMacOSWizard([]string{"--non-interactive"}, nil, &out)
		_, _, err = w.probeVZBaseline(t.Context(), probeOptions{
			layout:    l,
			vmsDir:    l.VMs,
			guestType: "macos",
			baseline:  "ci-macos",
			cpu:       2,
			memGB:     4,
			runtime:   rt,
			fetchRunner: func(context.Context, string, runner.Target, io.Writer) (runner.Archive, error) {
				return runner.Archive{}, errors.New("offline")
			},
		})
		if err == nil || !strings.Contains(err.Error(), "cleanup failed") {
			t.Fatalf("expected propagated cleanup error, got %v", err)
		}
		// Record must remain in instances.json when VM deletion failed.
		if _, statErr := os.Stat(filepath.Join(l.State, "instances.json")); statErr != nil {
			t.Fatalf("expected retained instances.json after failed delete: %v", statErr)
		}
	})
}

func TestPublishImportAtomicAndImmutable(t *testing.T) {
	store := vm.Store(t.TempDir())
	stageRoot, err := newImportStageRoot(string(store))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(stageRoot) }()
	staged := vm.Store(stageRoot).Dir("ci-macos")
	writeFakeMacOSBaseline(t, vm.Store(stageRoot), "ci-macos")
	m, err := vm.ReadManifest(staged)
	if err != nil {
		t.Fatal(err)
	}
	m.Guest.Sudo = true
	if err := store.PublishImport(staged, "ci-macos", m); err != nil {
		t.Fatal(err)
	}
	got, err := vm.ReadManifest(store.Dir("ci-macos"))
	if err != nil || !got.Guest.Sudo {
		t.Fatalf("published manifest = %+v, %v; want Sudo=true", got, err)
	}
	// Publishing over an existing baseline must fail without modifying it.
	staged2 := vm.Store(stageRoot).Dir("ci-macos-2")
	writeFakeMacOSBaseline(t, vm.Store(stageRoot), "ci-macos-2")
	m.Guest.Sudo = false
	if err := store.PublishImport(staged2, "ci-macos", m); err == nil {
		t.Fatal("PublishImport overwrote an existing baseline")
	}
	still, err := vm.ReadManifest(store.Dir("ci-macos"))
	if err != nil || !still.Guest.Sudo {
		t.Fatalf("existing baseline was modified: %+v, %v", still, err)
	}
}
