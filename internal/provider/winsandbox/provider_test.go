package winsandbox

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/wsb"
)

const (
	controller = "ctl-test"
	instance   = "bivouac-sandbox-i1"
	foreignID  = "0e1d2c3b-4a59-4867-8766-554433221100"
)

type fakeClient struct {
	mu      sync.Mutex
	calls   []string
	listed  []string
	started func(id string) (string, error) // returns the started ID
	exec    func() (uint32, error)
}

func (f *fakeClient) note(call string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, call)
}

func (f *fakeClient) Version(context.Context) (wsb.Version, error) {
	f.note("version")
	return wsb.Version{0, 8, 114, 0}, nil
}

func (f *fakeClient) Start(_ context.Context, id string, config wsb.Config) error {
	f.note("start " + id)
	if config.Networking != wsb.Enable || config.VGpu != wsb.Enable || config.MemoryMB != 4096 || len(config.MappedFolders) != 0 {
		return errors.New("unexpected config")
	}
	started, err := id, error(nil)
	if f.started != nil {
		started, err = f.started(id)
	}
	if started != "" {
		f.mu.Lock()
		f.listed = append(f.listed, started)
		f.mu.Unlock()
	}
	if err == nil && started != id {
		err = &wsb.MismatchError{Started: started}
	}
	return err
}

func (f *fakeClient) List(context.Context) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, "list")
	return slices.Clone(f.listed), nil
}

func (f *fakeClient) Exec(_ context.Context, id string, argv []string) (uint32, error) {
	f.note("exec " + id + " " + strings.Join(argv, " "))
	if f.exec != nil {
		return f.exec()
	}
	return 0, nil
}

func (f *fakeClient) Stop(_ context.Context, id string) error {
	f.note("stop " + id)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listed = slices.DeleteFunc(f.listed, func(listed string) bool { return listed == id })
	return nil
}

// mutations are the calls that change sandboxes.
func (f *fakeClient) mutations() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.DeleteFunc(slices.Clone(f.calls), func(c string) bool { return c == "list" || c == "version" })
}

type fixture struct {
	p      *Provider
	client *fakeClient
	pool   Pool
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{client: &fakeClient{}, pool: Pool{KernelBytes: 1 << 30, PhysicalBytes: 32 << 30}}
	p, err := New(Options{
		Name: "sandbox", ControllerID: controller, Dir: filepath.Join(t.TempDir(), "records"), MemoryMB: 4096, GPU: true,
		Limits:   Limits{WarnPercent: 25, LimitPercent: 50},
		Resolve:  func() (Client, error) { return f.client, nil },
		ReadPool: func() (Pool, error) { return f.pool, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	p.poll = time.Millisecond
	f.p = p
	return f
}

func spec(name string) provider.Spec {
	return provider.Spec{Name: name, MemoryMB: 4096, Meta: provider.Metadata{ControllerID: controller, InstanceID: strings.TrimPrefix(name, "bivouac-sandbox-"), CreatedAt: "2026-12-01T00:00:00Z"}}
}

func (f *fixture) create(t *testing.T, name string) record {
	t.Helper()
	if err := f.p.Create(context.Background(), spec(name)); err != nil {
		t.Fatal(err)
	}
	rec, err := f.p.load(name)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func TestCreateRecordsBeforeStart(t *testing.T) {
	f := newFixture(t)
	rec := f.create(t, instance)
	if len(f.client.calls) != 0 || !validGUID(rec.SandboxID) || rec.Meta != spec(instance).Meta {
		t.Fatal("create called wsb or recorded a bad GUID", f.client.calls, rec)
	}
	if fi, err := os.Stat(filepath.Join(f.p.opts.Dir, instance+".json")); err != nil || fi.Size() > maxRecord {
		t.Fatal("record not written", err)
	}
	if err := f.p.Create(context.Background(), spec(instance)); err == nil {
		t.Fatal("create replaced an existing record")
	}
	f.client.started = func(id string) (string, error) {
		if stored, err := f.p.load(instance); err != nil || stored.SandboxID != id {
			t.Error("wsb start ran before the GUID was recorded", err)
		}
		return id, nil
	}
	var launch bytes.Buffer
	if err := f.p.Start(context.Background(), instance, &launch); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.client.mutations(), []string{"start " + rec.SandboxID}) || !strings.Contains(launch.String(), rec.SandboxID) {
		t.Fatal("start", f.client.calls, launch.String())
	}
}

func TestCreateRefusesForeignSpecs(t *testing.T) {
	f := newFixture(t)
	for name, s := range map[string]provider.Spec{
		"controller": func() provider.Spec { s := spec(instance); s.Meta.ControllerID = "other"; return s }(),
		"prefix":     func() provider.Spec { s := spec(instance); s.Name = "bivouac-other-i1"; return s }(),
		"instance":   func() provider.Spec { s := spec(instance); s.Meta.InstanceID = "i2"; return s }(),
		"uppercase":  spec("bivouac-sandbox-I1"),
		"separator":  spec(`bivouac-sandbox-..\x`),
		"memory":     func() provider.Spec { s := spec(instance); s.MemoryMB = 8192; return s }(),
		"cpu":        func() provider.Spec { s := spec(instance); s.CPU = 2; return s }(),
	} {
		if err := f.p.Create(context.Background(), s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if recs, err := f.p.records(); err != nil || len(recs) != 0 {
		t.Fatal("refused specs left records", recs, err)
	}
}

func TestStartRefusesBusySlotAndBlockedAdmission(t *testing.T) {
	f := newFixture(t)
	f.create(t, instance)
	other := f.create(t, "bivouac-sandbox-i2")
	for name, listed := range map[string]string{"foreign": foreignID, "ours": other.SandboxID} {
		f.client.listed = []string{listed}
		if err := f.p.Start(context.Background(), instance, &bytes.Buffer{}); !errors.Is(err, wsb.ErrSlotBusy) {
			t.Errorf("%s sandbox: %v", name, err)
		}
	}
	f.client.listed = nil
	f.pool.KernelBytes = 17 << 30
	if err := f.p.Start(context.Background(), instance, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "admission blocked") {
		t.Fatal("blocked admission started", err)
	}
	if len(f.client.mutations()) != 0 {
		t.Fatal("refused starts called wsb", f.client.calls)
	}
}

func TestStartMismatchRecordsStartedSandbox(t *testing.T) {
	f := newFixture(t)
	f.create(t, instance)
	f.client.started = func(string) (string, error) { return foreignID, nil }
	if err := f.p.Start(context.Background(), instance, &bytes.Buffer{}); !errors.Is(err, wsb.ErrIDMismatch) {
		t.Fatal(err)
	}
	if rec, err := f.p.load(instance); err != nil || rec.SandboxID != foreignID {
		t.Fatal("started ID not recorded", rec, err)
	}
	if st, err := f.p.Status(context.Background(), instance); err != nil || !st.Running || !st.Owned {
		t.Fatal("mismatched sandbox not reported running", st, err)
	}
	if err := f.p.Delete(context.Background(), instance); err != nil {
		t.Fatal(err)
	}
	if got := f.client.mutations(); got[len(got)-1] != "stop "+foreignID {
		t.Fatal("teardown did not stop the started sandbox", got)
	}
}

func TestStopAndDeleteNeverTouchUnrecordedSandboxes(t *testing.T) {
	f := newFixture(t)
	f.create(t, instance)
	f.client.listed = []string{foreignID}
	if err := f.p.Stop(context.Background(), instance, time.Second); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bivouac-sandbox-missing", "bivouac-other-i1", foreignID} {
		if err := f.p.Stop(context.Background(), name, time.Second); err == nil {
			t.Errorf("stop %s succeeded", name)
		}
		if err := f.p.Delete(context.Background(), name); err == nil {
			t.Errorf("delete %s succeeded", name)
		}
	}
	notOurs := f.create(t, "bivouac-sandbox-i2")
	notOurs.Meta.ControllerID = "other"
	if err := f.p.save(notOurs); err != nil {
		t.Fatal(err)
	}
	f.client.listed = append(f.client.listed, notOurs.SandboxID)
	if err := f.p.Delete(context.Background(), notOurs.Name); !errors.Is(err, provider.ErrNotOwned) {
		t.Fatal("deleted another controller's record", err)
	}
	if err := f.p.Delete(context.Background(), instance); err != nil {
		t.Fatal(err)
	}
	if len(f.client.mutations()) != 0 {
		t.Fatal("stop or delete touched an unrecorded or foreign sandbox", f.client.calls)
	}
	if st, err := f.p.Status(context.Background(), instance); err != nil || st.Exists {
		t.Fatal("record survived delete", st, err)
	}
}

func TestListAndStatus(t *testing.T) {
	f := newFixture(t)
	running := f.create(t, instance)
	f.create(t, "bivouac-sandbox-i2")
	f.client.listed = []string{foreignID, running.SandboxID}
	owned, foreign, err := f.p.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	slices.SortFunc(owned, func(a, b provider.Owned) int { return strings.Compare(a.Name, b.Name) })
	if len(owned) != 2 || owned[0].Name != instance || !owned[0].Running || owned[1].Running || owned[0].Meta != running.Meta {
		t.Fatal("owned", owned)
	}
	if !slices.Equal(foreign, []provider.Foreign{{Name: foreignID, Running: true}}) {
		t.Fatal("foreign", foreign)
	}
	st, err := f.p.Status(context.Background(), instance)
	if err != nil || st != (provider.Status{Exists: true, Running: true, Owned: true, Meta: running.Meta}) {
		t.Fatal("status", st, err)
	}
	if st, err := f.p.Status(context.Background(), "bivouac-sandbox-none"); err != nil || st.Exists {
		t.Fatal("missing status", st, err)
	}
	if err := os.WriteFile(filepath.Join(f.p.opts.Dir, "bivouac-sandbox-bad.json"), []byte(`{"name":"bivouac-sandbox-bad","sandbox_id":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.p.List(context.Background()); err == nil {
		t.Fatal("corrupt record ignored")
	}
}

func TestWaitReady(t *testing.T) {
	f := newFixture(t)
	rec := f.create(t, instance)
	f.client.listed = []string{rec.SandboxID}
	attempts := 0
	f.client.exec = func() (uint32, error) {
		attempts++
		if attempts == 1 {
			return 0, wsb.ErrNotRunning
		}
		if attempts == 2 {
			return 1, nil
		}
		return 0, nil
	}
	if err := f.p.WaitReady(context.Background(), instance); err != nil || attempts != 3 {
		t.Fatal(err, attempts)
	}
	if !slices.Contains(f.client.calls, `exec `+rec.SandboxID+` C:\Windows\System32\cmd.exe /c exit 0`) {
		t.Fatal("probe", f.client.calls)
	}
	f.client.listed = nil
	if err := f.p.WaitReady(context.Background(), instance); err == nil || !strings.Contains(err.Error(), "no longer listed") {
		t.Fatal("vanished sandbox", err)
	}
}

func TestRunnerOperationsAreNotRetryable(t *testing.T) {
	f := newFixture(t)
	_, err := f.p.RunnerStatus(context.Background(), instance)
	var transport provider.TransportFailure
	if err == nil || errors.As(err, &transport) {
		t.Fatal("runner status", err)
	}
	if caps := f.p.Capabilities(); caps.HostLimit != 1 || caps.GPU != provider.GPUParavirtualized || caps.DesktopSession {
		t.Fatal("capabilities", caps)
	}
	if err := f.p.Activate(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestAdmission(t *testing.T) {
	limits := Limits{WarnPercent: 25, LimitPercent: 50}
	for _, tc := range []struct {
		kernel  uint64
		blocked bool
		warn    bool
	}{{8, false, false}, {25, false, false}, {26, false, true}, {50, false, true}, {51, true, false}} {
		a := limits.Admit(Pool{KernelBytes: tc.kernel << 20, PhysicalBytes: 100 << 20})
		if a.Blocked != tc.blocked || (a.Reason != "") != (tc.blocked || tc.warn) {
			t.Errorf("%d%%: %+v", tc.kernel, a)
		}
	}
	if !limits.Admit(Pool{}).Blocked {
		t.Fatal("empty reading admitted")
	}
	f := newFixture(t)
	f.p.opts.ReadPool = func() (Pool, error) { return Pool{}, errors.New("probe failed") }
	if !f.p.Admission().Blocked {
		t.Fatal("unmeasured pool admitted")
	}
}
