package manager

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/runner"
)

type validationProvider struct {
	provider.Provider
	archive chan runner.Archive
	failure error
}

func (p validationProvider) WaitReady(ctx context.Context, name string) error {
	a, ok := runner.FromContext(ctx)
	if !ok {
		return errors.New("missing selected runner")
	}
	p.archive <- a
	if p.failure != nil {
		return p.failure
	}
	return p.Provider.WaitReady(ctx, name)
}

func TestDisposableRunnerValidation(t *testing.T) {
	for _, bad := range []bool{false, true} {
		t.Run(fmt.Sprintf("invalid=%t", bad), func(t *testing.T) {
			h := newHarness(t, func(c *config.Config) { c.Budget.MaxInstances = 1 })
			store := &runner.Store{Dir: t.TempDir(), Target: "osx-arm64"}
			hash := strings.Repeat("a", 64)
			data := fmt.Sprintf(`{"pin":"2.1.1","pending":{"version":"2.1.1","sha256":"%s","size":1}}`, hash)
			if err := os.WriteFile(filepath.Join(store.Dir, "versions.json"), []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(store.Dir, hash+".tar.gz"), []byte("x"), 0600); err != nil {
				t.Fatal(err)
			}
			p := validationProvider{Provider: h.fp, archive: make(chan runner.Archive, 1)}
			if bad {
				p.failure = runner.Invalid(errors.New("version mismatch"))
			}
			h.m.o.Providers["macos"] = p
			h.m.o.Runners = map[string]*runner.Store{"macos": store}
			h.m.accepting.Store(true)
			ctx, cancel := context.WithCancel(t.Context())
			defer func() { cancel(); h.m.Wait() }()
			if c, _ := h.m.capacity(ctx, "macos"); c != 0 {
				t.Fatal("unvalidated pin admitted work")
			}
			h.m.validatePendingRunner(ctx)
			h.eventually("candidate delivered", func() bool { return len(p.archive) > 0 })
			if a := <-p.archive; a.Version != "2.1.1" || a.SHA256 != hash {
				t.Fatal(a)
			}
			if !bad {
				inst := h.instanceNamed("")
				if inst == nil || !inst.RunnerProbe || len(h.m.activeFor("macos")) != 0 {
					t.Fatal("probe counted as a demand runner")
				}
				if !h.m.needsRuntime("macos") {
					t.Fatal("validation guest would be skipped during startup recovery")
				}
				if c, _ := h.m.hostCapacity(ctx, "macos", nil); c != 0 {
					t.Fatal("probe did not consume host slot")
				}
				h.fp.MarkReady(inst.Name)
			}
			h.m.Wait()
			if len(h.gh.JITNames()) != 0 || len(h.fp.Names()) != 0 || len(h.store.List()) != 0 {
				t.Fatal("probe registered a runner or leaked a guest")
			}
			if a, err := store.Candidate(); err != nil || a.Version != "" {
				t.Fatal("probe immediately retried", a, err)
			}
			c, _ := h.m.capacity(ctx, "macos")
			if (c > 0) == bad {
				t.Fatalf("unexpected capacity %d", c)
			}
		})
	}
}
