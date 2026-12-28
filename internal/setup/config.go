package setup

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/BurntSushi/toml"
	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
)

type Sizing struct {
	Budget        config.Budget
	CPU, MemoryGB int
}

const HostReserveGB = 5

func Size(host hostinfo.Info) (Sizing, error) {
	if host.CPUs <= 0 || host.MemoryBytes == 0 {
		return Sizing{}, errors.New("could not determine host CPU count or physical memory")
	}
	budget := config.Budget{MaxInstances: 1, ReserveCPU: 4, ReserveMemoryGB: HostReserveGB}
	// Match the manager's whole-GiB admission check after hardware reservations.
	gb := int(host.MemoryBytes >> 30)
	cpu := min(8, host.CPUs-budget.ReserveCPU)
	const memory = 8
	if cpu < 4 || gb-budget.ReserveMemoryGB < memory {
		return Sizing{}, fmt.Errorf("detected %d logical CPUs and %d GiB of usable RAM. This profile needs at least %d logical CPUs and %d GiB including host reserves", host.CPUs, gb, budget.ReserveCPU+4, budget.ReserveMemoryGB+memory)
	}
	return Sizing{Budget: budget, CPU: cpu, MemoryGB: memory}, nil
}

// Config emits only setup-owned settings. In particular, serializing the
// zero-value cache would disable the defaults applied when it is omitted.
func (s Sizing) Config(pool Pool, id string, win config.Provider, l config.Crosvm) ([]byte, error) {
	if s.Budget.MaxInstances != 1 {
		return nil, errors.New("setup on Windows requires one shared guest slot")
	}
	var options any
	switch {
	case win.HCS != nil && win.WinSandbox == nil:
		h := *win.HCS
		h.Experimental, h.GPU, h.CPU, h.MemoryGB = true, true, s.CPU, s.MemoryGB
		win.Type, options = "hcs", h
	case win.WinSandbox != nil && win.HCS == nil:
		w := *win.WinSandbox
		w.Experimental, w.GPU, w.MemoryGB = true, true, s.MemoryGB
		win.Type, options = "winsandbox", w
	default:
		return nil, errors.New("select exactly one Windows backend")
	}
	l.Experimental, l.GPU, l.CPU, l.MemoryGB = true, true, s.CPU, s.MemoryGB
	c := config.Config{Providers: map[string]config.Provider{
		"windows": win,
		"linux":   {Type: "crosvm", Crosvm: &l},
	}}
	if err := pool.Apply(&c, id); err != nil {
		return nil, err
	}
	providers := make(map[string]map[string]any)
	for name, p := range c.Providers {
		providers[name] = map[string]any{
			"type": p.Type, "scaleset": p.ScaleSet, "scaleset_labels": p.ScaleSetLabels,
		}
	}
	providers["windows"][win.Type] = options
	providers["linux"]["crosvm"] = l
	var b bytes.Buffer
	err := toml.NewEncoder(&b).Encode(map[string]any{
		"github": c.GitHub,
		"budget": map[string]int{
			"max_instances": s.Budget.MaxInstances, "reserve_cpu": s.Budget.ReserveCPU, "reserve_memory_gb": s.Budget.ReserveMemoryGB,
		},
		"providers": providers,
	})
	if err != nil {
		return nil, err
	}
	if _, err := config.Parse(b.Bytes()); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}
