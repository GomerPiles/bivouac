package vz

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/linuxguest"
	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/runner"
	"github.com/GomerPiles/bivouac/internal/state"
)

type runnerRuntime struct {
	callRuntime
	reply, command, data string
}

func (r *runnerRuntime) Exec(ctx context.Context, name string, argv []string, in io.Reader, out io.Writer) error {
	if len(argv) == 4 && argv[3] == "runner-capability" {
		_, err := io.WriteString(out, linuxguest.RunnerCapability)
		return err
	}
	if len(argv) >= 4 && argv[3] == "install-runner" {
		b, err := io.ReadAll(in)
		if err != nil {
			return err
		}
		r.command, r.data = strings.Join(argv, " "), string(b)
		_, err = io.WriteString(out, r.reply)
		return err
	}
	return r.callRuntime.Exec(ctx, name, argv, in, out)
}

func TestVZRunnerDelivery(t *testing.T) {
	a := runner.Archive{Path: filepath.Join(t.TempDir(), "runner"), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("archive"))), Size: 7, Version: "2.300.0"}
	if err := os.WriteFile(a.Path, []byte("archive"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, guest := range []string{"darwin", "linux"} {
		for _, reply := range []string{"invalid", a.Version} {
			t.Run(guest+"/"+reply, func(t *testing.T) {
				var p *Provider
				var r *recorder
				var name string
				if guest == "linux" {
					prov, rec, spec := linuxProvider(t)
					bootLinuxFixture(t, prov, spec)
					p, r, name = prov, rec.recorder, spec.Name
				} else {
					p, r = ownedFixture(t)
					name = fixtureName
				}
				rt := &runnerRuntime{callRuntime: p.rt.(callRuntime), reply: reply}
				p.rt = rt
				ctx := runner.WithArchive(t.Context(), a)
				err := p.WaitReady(ctx, name)
				if (err == nil) != (reply == a.Version) || runner.IsInvalid(err) != (reply == "invalid") || !strings.HasSuffix(rt.data, "\narchive") {
					t.Fatal("VZ runner readiness", err, rt.command)
				}
				if err != nil {
					return
				}
				if err := p.StartRunner(ctx, name, []byte("fixture")); err != nil {
					t.Fatal(err)
				}
				if guest == "linux" {
					var cfg linuxguest.GuestConfig
					input := r.stdin["Exec "+name+" "+linuxguest.PreparedHelper+" guest linux prepare"]
					if rt.command != linuxguest.PreparedHelper+" guest linux install-runner" || json.Unmarshal([]byte(input), &cfg) != nil || cfg.RunnerDir != linuxguest.ManagedRunnerDir {
						t.Fatal("Linux helper did not select managed directory")
					}
				} else {
					dir, err := p.runnerDir(name)
					if err != nil || rt.command != guestHelper+" guest macos install-runner "+dir || r.stdin["Exec "+name+" "+guestPath+" start "+dir+"/"+linuxguest.RuntimeDir] != "fixture" {
						t.Fatal("Darwin JIT did not select managed directory", err)
					}
				}
			})
		}
	}
}

func TestPairValidationProbeSkipsEngine(t *testing.T) {
	p, r, _ := pairProvider(t)
	_ = p.records.Remove("pair")
	name := "bivouac-macos-probe"
	if err := p.records.Put(&state.Instance{
		ID: "probe", Provider: "macos", Name: name, RunnerProbe: true, CPU: 4, MemoryGB: 8, Phase: state.PhaseCreating,
	}); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(p.vmDir(name), 0o700); err != nil {
		t.Fatal(err)
	}
	a := runner.Archive{Path: filepath.Join(t.TempDir(), "runner"), SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("archive"))), Size: 7, Version: "2.300.0"}
	if err := os.WriteFile(a.Path, []byte("archive"), 0600); err != nil {
		t.Fatal(err)
	}
	relayCalled := false
	p.startRelay = func(context.Context, RelayPlan) (Process, error) {
		relayCalled = true
		return nil, errors.New("unexpected relay")
	}
	rt := &runnerRuntime{callRuntime: p.rt.(callRuntime), reply: a.Version}
	p.rt = rt
	ctx := runner.WithArchive(t.Context(), a)
	spec := provider.Spec{Name: name, Baseline: "base", CPU: 4, MemoryMB: 8192, Meta: provider.Metadata{ControllerID: "ctl-1", InstanceID: "probe"}}
	if err := p.Create(ctx, spec); err != nil {
		t.Fatal(err)
	}
	if err := p.Start(ctx, name, io.Discard); err != nil {
		t.Fatal(err)
	}
	if err := p.WaitReady(ctx, name); err != nil {
		t.Fatal(err)
	}
	if relayCalled {
		t.Fatal("validation probe started container relay")
	}
	for _, c := range r.calls {
		if strings.Contains(strings.Join(c, " "), "-engine") {
			t.Fatalf("validation probe touched engine VM: %v", c)
		}
	}
	if err := p.StartRunner(ctx, name, []byte("jit")); !errors.Is(err, provider.ErrNotOwned) {
		t.Fatalf("validation probe accepted JIT delivery: %v", err)
	}
	owned, foreign, err := p.List(ctx)
	if err != nil || len(owned) != 1 || owned[0].Name != name || len(foreign) != 0 {
		t.Fatalf("probe list: owned=%v foreign=%v err=%v", owned, foreign, err)
	}
	if st, err := p.Status(ctx, name); err != nil || !st.Exists || !st.Running || !st.Owned {
		t.Fatalf("probe status: %+v %v", st, err)
	}
	if err := p.Stop(ctx, name, time.Second); err != nil {
		t.Fatal(err)
	}
	if err := p.Delete(ctx, name); err != nil {
		t.Fatal(err)
	}
	if st, err := p.Status(ctx, name); err != nil || st.Exists {
		t.Fatalf("probe not deleted: %+v %v", st, err)
	}
}
