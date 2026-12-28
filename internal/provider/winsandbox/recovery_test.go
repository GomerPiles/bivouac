package winsandbox

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/wsb"
)

func TestTombstoneRequiresProofOfReboot(t *testing.T) {
	for _, which := range []string{"same", "unknown", "foreign", "staged", "reboot"} {
		t.Run(which, func(t *testing.T) {
			f := newFixture(t)
			rec := f.create(t, instance)
			rec.StartPending, rec.BootID = true, strings.Repeat("1", 32)
			f.p.boot = strings.Repeat("2", 32)
			switch which {
			case "same":
				f.p.boot = rec.BootID
			case "unknown":
				f.p.boot = ""
			case "foreign":
				rec.Meta.ControllerID = "another-controller"
			case "staged":
				rec.Staged = true
			}
			if err := f.p.save(rec); err != nil {
				t.Fatal(err)
			}
			if err := f.p.Activate(t.Context()); err != nil {
				t.Fatal(err)
			}
			_, err := f.p.load(rec.Name)
			if which == "reboot" {
				if !errors.Is(err, provider.ErrNotFound) || f.p.MayStartLate() {
					t.Fatal("old tombstone retained", err)
				}
			} else if err != nil {
				t.Fatal("unsafe tombstone removal", err)
			}
			if len(f.client.mutations()) != 0 {
				t.Fatal("cleanup touched a guest")
			}
		})
	}
}

func TestOldSandboxGUIDIsForeignAfterReboot(t *testing.T) {
	f := newFixture(t)
	ctx := t.Context()
	rec := f.create(t, instance)
	f.p.boot = strings.Repeat("1", 32)
	if err := f.p.Start(ctx, instance, io.Discard); err != nil {
		t.Fatal(err)
	}
	f.p.boot = strings.Repeat("2", 32)
	owned, foreign, err := f.p.List(ctx)
	if err != nil || len(owned) != 1 || owned[0].Running || len(foreign) != 1 || foreign[0].Name != rec.SandboxID {
		t.Fatal("reused GUID classified as owned", err)
	}
	if err := f.p.Delete(ctx, instance); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(f.client.mutations(), []string{"start " + rec.SandboxID}) {
		t.Fatal("teardown stopped a new session with the same GUID")
	}
}

func TestLateSandboxStart(t *testing.T) {
	ctx := t.Context()
	f := newFixture(t)
	rec := f.create(t, instance)
	f.client.started = func(id string) (string, error) {
		stored, err := f.p.load(instance)
		if err != nil || !stored.StartPending || !stored.Staged || stored.SandboxID != id {
			t.Fatal("start dispatched before durable intent", err)
		}
		return "", context.DeadlineExceeded
	}
	if err := f.p.Start(ctx, instance, io.Discard); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
	if err := f.p.Delete(ctx, instance); err != nil {
		t.Fatal(err)
	}
	p, err := New(f.p.opts)
	if err != nil {
		t.Fatal(err)
	}
	if st, err := p.Status(ctx, instance); err != nil || st.Exists {
		t.Fatal("absent sandbox still holds a reservation", st, err)
	}
	if err := p.Start(ctx, instance, io.Discard); err == nil {
		t.Fatal("reissued an uncertain start")
	}
	f.client.listed = []string{foreignID}
	owned, foreign, err := p.List(ctx)
	if err != nil || len(owned) != 0 || len(foreign) != 1 || foreign[0].Name != foreignID {
		t.Fatal("unrelated sandbox matched", owned, foreign, err)
	}
	// A new object at the old staging path is not ours.
	if err := os.Mkdir(p.input(instance), 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(p.input(instance), "runner.zip")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f.client.listed = []string{rec.SandboxID}
	owned, foreign, err = p.List(ctx)
	want := provider.Owned{Name: instance, Running: true, Meta: rec.Meta}
	if err != nil || len(owned) != 1 || owned[0] != want || len(foreign) != 0 {
		t.Fatal("late sandbox lost", owned, foreign, err)
	}
	if err := p.Stop(ctx, instance, 0); err != nil {
		t.Fatal(err)
	}
	if err := p.Delete(ctx, instance); err != nil {
		t.Fatal(err)
	}
	if _, err := p.load(instance); !errors.Is(err, provider.ErrNotFound) {
		t.Fatal("retained a resolved start", err)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatal("removed unrelated staging data", err)
	}
	if !slices.Equal(f.client.mutations(), []string{"start " + rec.SandboxID, "stop " + rec.SandboxID}) {
		t.Fatal("unexpected lifecycle calls", f.client.calls)
	}
}

func TestResolvedStartsLeaveNoTombstone(t *testing.T) {
	for _, result := range []error{nil, wsb.ErrSlotBusy} {
		f := newFixture(t)
		f.create(t, instance)
		if result != nil {
			f.client.started = func(string) (string, error) { return "", result }
		}
		if err := f.p.Start(t.Context(), instance, io.Discard); !errors.Is(err, result) {
			t.Fatal(err)
		}
		f.client.listed = nil
		if err := f.p.Delete(t.Context(), instance); err != nil {
			t.Fatal(err)
		}
		if _, err := f.p.load(instance); !errors.Is(err, provider.ErrNotFound) {
			t.Fatal("retained resolved start", result, err)
		}
	}
}
