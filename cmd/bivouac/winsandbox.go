package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/GomerPiles/bivouac/internal/command"
	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/provider/winsandbox"
	"github.com/GomerPiles/bivouac/internal/state"
	"github.com/GomerPiles/bivouac/internal/wsb"
)

// buildWinSandboxProvider keeps ownership records beside the state file. It
// does not call wsb.
func buildWinSandboxProvider(name string, cfg config.WinSandbox, store *state.Store) (*winsandbox.Provider, error) {
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	warn, limit := cfg.KernelPoolPercents()
	return winsandbox.New(winsandbox.Options{
		Window: cfg.Window,
		Name:   name, ControllerID: store.ControllerID(), Dir: filepath.Join(filepath.Dir(store.Path()), "winsandbox", name),
		MemoryMB: cfg.MemoryGB * 1024, GPU: cfg.GPU, Limits: winsandbox.Limits{WarnPercent: warn, LimitPercent: limit},
		Resolve: resolveWSB, ReadPool: winsandbox.ReadPool,
		Executable: exe, Trusted: cfg.Trusted, RunnerArchive: cfg.RunnerArchive, RunnerSHA256: cfg.RunnerSHA256,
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
	if err := winsandbox.CheckArchive(cfg.RunnerArchive, cfg.RunnerSHA256); err != nil {
		add("FAIL", "Sandbox runner", err.Error())
	} else {
		add("PASS", "Sandbox runner", "pinned Windows runner archive")
	}
	add("WARN", "Windows Sandbox", "trusted jobs only. Sandbox can reach the host and LAN, and repeated launches consume kernel memory until reboot")
	if gb := int(host.MemoryBytes >> 30); gb > 0 && cfg.MemoryGB > gb-budget.ReserveMemoryGB {
		add("FAIL", "budget "+name, "guest memory exceeds host capacity after reservations")
	}
}
