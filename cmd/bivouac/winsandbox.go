package main

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/GomerPiles/bivouac/internal/command"
	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/provider/winsandbox"
	"github.com/GomerPiles/bivouac/internal/state"
	"github.com/GomerPiles/bivouac/internal/wsb"
)

// errWinSandboxRefused keeps the daemon from churning sandbox sessions and
// GitHub registrations until the runner transport exists.
func errWinSandboxRefused(name string) error {
	return fmt.Errorf("provider %q: winsandbox cannot run jobs until the runner transport lands", name)
}

// buildWinSandboxProvider keeps ownership records beside the state file. It
// does not call wsb. The daemon refuses the type until the runner transport
// exists.
func buildWinSandboxProvider(name string, cfg config.WinSandbox, store *state.Store) (*winsandbox.Provider, error) {
	warn, limit := cfg.KernelPoolPercents()
	return winsandbox.New(winsandbox.Options{
		Name: name, ControllerID: store.ControllerID(), Dir: filepath.Join(filepath.Dir(store.Path()), "winsandbox", name),
		MemoryMB: cfg.MemoryGB * 1024, GPU: cfg.GPU, Limits: winsandbox.Limits{WarnPercent: warn, LimitPercent: limit},
		Resolve: resolveWSB, ReadPool: winsandbox.ReadPool,
	})
}

func resolveWSB() (winsandbox.Client, error) {
	client, err := wsb.New(command.Native{})
	if err != nil {
		return nil, err
	}
	return client, nil
}

func doctorWinSandbox(ctx context.Context, name string, cfg config.WinSandbox, host hostinfo.Info, budget config.Budget, resolve func() (winsandbox.Client, error), readPool func() (winsandbox.Pool, error), add func(level, name, detail string)) {
	if client, err := resolve(); err != nil {
		add("FAIL", "winsandbox "+name, err.Error())
	} else if v, err := client.Version(ctx); err != nil {
		add("FAIL", "winsandbox "+name, err.Error())
	} else {
		add("PASS", "winsandbox "+name, "wsb "+v.String()+"; no sandbox started")
	}
	warn, limit := cfg.KernelPoolPercents()
	if pool, err := readPool(); err != nil {
		add("FAIL", "kernel pool "+name, err.Error())
	} else if a := (winsandbox.Limits{WarnPercent: warn, LimitPercent: limit}).Admit(pool); a.Blocked {
		add("FAIL", "kernel pool "+name, a.Reason)
	} else if a.Reason != "" {
		add("WARN", "kernel pool "+name, a.Reason)
	} else {
		add("PASS", "kernel pool "+name, fmt.Sprintf("%.1f%% of physical memory (warn %d%%, limit %d%%)", pool.Percent(), warn, limit))
	}
	add("FAIL", "Windows Sandbox", errWinSandboxRefused(name).Error()+"; the daemon refuses this type for now")
	if gb := int(host.MemoryBytes >> 30); gb > 0 && cfg.MemoryGB > gb-budget.ReserveMemoryGB {
		add("FAIL", "budget "+name, "guest memory exceeds host capacity after reservations")
	}
}
