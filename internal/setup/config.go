package setup

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/BurntSushi/toml"
	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/vzrecipe"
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

type WindowsOptions struct {
	Windows   config.Provider
	Linux     *config.Crosvm
	AutoPause bool
}

// Config emits only setup-owned settings. In particular, serializing the
// zero-value cache would disable the defaults applied when it is omitted.
func (s Sizing) Config(pool Pool, id string, opts WindowsOptions) ([]byte, error) {
	if s.Budget.MaxInstances != 1 {
		return nil, errors.New("setup on Windows requires one shared guest slot")
	}
	win := opts.Windows
	var options any
	switch {
	case win.HCS != nil && win.WinSandbox != nil:
		return nil, errors.New("select only one Windows backend")
	case win.HCS != nil:
		h := *win.HCS
		h.Experimental, h.GPU, h.CPU, h.MemoryGB = true, true, s.CPU, s.MemoryGB
		win.Type, options = "hcs", h
	case win.WinSandbox != nil:
		w := *win.WinSandbox
		w.Experimental, w.GPU, w.MemoryGB = true, true, s.MemoryGB
		win.Type, options = "winsandbox", w
	}
	c := config.Config{Providers: make(map[string]config.Provider)}
	if options != nil {
		c.Providers["windows"] = win
	}
	if opts.Linux != nil {
		l := *opts.Linux
		if l.ManagedRuntime {
			l.Binary, l.BinarySHA256, l.GfxstreamSHA256, l.QemuImg = "", "", "", ""
		}
		l.Experimental, l.GPU, l.CPU, l.MemoryGB = true, true, s.CPU, s.MemoryGB
		c.Providers["linux"] = config.Provider{Type: "crosvm", Crosvm: &l}
	}
	if err := pool.Apply(&c, id); err != nil {
		return nil, err
	}
	providers := make(map[string]map[string]any)
	for name, p := range c.Providers {
		providers[name] = map[string]any{
			"type": p.Type, "scaleset": p.ScaleSet, "scaleset_labels": p.ScaleSetLabels,
		}
		if name == "linux" {
			providers[name][p.Type] = p.Crosvm
		} else {
			providers[name][p.Type] = options
		}
	}
	settings := map[string]any{
		"github": c.GitHub,
		"budget": map[string]int{
			"max_instances": s.Budget.MaxInstances, "reserve_cpu": s.Budget.ReserveCPU, "reserve_memory_gb": s.Budget.ReserveMemoryGB,
		},
		"providers": providers,
	}
	if opts.AutoPause {
		settings["presence"] = map[string]bool{"enabled": true}
	}
	var b bytes.Buffer
	if err := toml.NewEncoder(&b).Encode(settings); err != nil {
		return nil, err
	}
	if _, err := config.Parse(b.Bytes()); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// MacOSOptions selects which providers to enable and optional budget overrides
// for Apple Silicon macOS hosts.
type MacOSOptions struct {
	EnableMacOS  bool
	EnableLinux  bool
	ForeignSlots int
	MaxInstances int
	CPU          int
	MemoryGB     int
}

// MacOSSizing describes safe CPU, memory, and Apple macOS guest-slot budgets
// computed from host capacity.
type MacOSSizing struct {
	Budget          config.Budget
	MacOSCPU        int
	MacOSMemoryGB   int
	LinuxCPU        int
	LinuxMemoryGB   int
	HostVMLimit     int
	ForeignSlots    int
	AvailableMacVMs int
}

const appleMacOSVMLimit = 2

func SizeMacOS(host hostinfo.Info, opts MacOSOptions) (MacOSSizing, error) {
	if !opts.EnableMacOS && !opts.EnableLinux {
		return MacOSSizing{}, errors.New("select at least one runner OS (macOS or Linux)")
	}
	if host.CPUs <= 0 || host.MemoryBytes == 0 {
		return MacOSSizing{}, errors.New("could not determine host CPU count or physical memory")
	}
	if opts.ForeignSlots < 0 || opts.ForeignSlots > appleMacOSVMLimit {
		return MacOSSizing{}, fmt.Errorf("foreign_slots must be between 0 and %d", appleMacOSVMLimit)
	}
	availMacSlots := appleMacOSVMLimit - opts.ForeignSlots
	if opts.EnableMacOS && availMacSlots < 1 {
		return MacOSSizing{}, fmt.Errorf("macOS allows at most %d guests per host; with foreign_slots=%d no macOS VM slot remains", appleMacOSVMLimit, opts.ForeignSlots)
	}
	gb := int(host.MemoryBytes >> 30)
	reserveCPU := 2
	if host.CPUs >= 14 {
		reserveCPU = 4
	}
	reserveMem := 6
	switch {
	case gb >= 28:
		reserveMem = 8
	case gb < 14:
		reserveMem = 4
	}
	availCPU := host.CPUs - reserveCPU
	availMem := gb - reserveMem

	var s MacOSSizing
	s.HostVMLimit = appleMacOSVMLimit
	s.ForeignSlots = opts.ForeignSlots
	s.AvailableMacVMs = availMacSlots
	s.Budget.ReserveCPU = reserveCPU
	s.Budget.ReserveMemoryGB = reserveMem

	if opts.EnableMacOS {
		cpu := min(4, availCPU)
		mem := min(8, availMem)
		if opts.CPU > 0 {
			cpu = opts.CPU
		}
		if opts.MemoryGB > 0 {
			mem = opts.MemoryGB
		}
		if cpu < 2 || mem < 4 || cpu > availCPU || mem > availMem {
			return MacOSSizing{}, fmt.Errorf("detected %d CPUs and %d GiB RAM (%d CPUs and %d GiB usable after host reserves); macOS guests need at least 2 CPUs and 4 GiB", host.CPUs, gb, max(0, availCPU), max(0, availMem))
		}
		s.MacOSCPU = cpu
		s.MacOSMemoryGB = mem
	}
	if opts.EnableLinux {
		cpu := min(4, availCPU)
		mem := min(4, availMem)
		if opts.CPU > 0 {
			cpu = opts.CPU
		}
		if opts.MemoryGB > 0 {
			mem = opts.MemoryGB
		}
		if cpu < 2 || mem < 2 || cpu > availCPU || mem > availMem {
			return MacOSSizing{}, fmt.Errorf("detected %d CPUs and %d GiB RAM (%d CPUs and %d GiB usable after host reserves); Linux guests need at least 2 CPUs and 2 GiB", host.CPUs, gb, max(0, availCPU), max(0, availMem))
		}
		s.LinuxCPU = cpu
		s.LinuxMemoryGB = mem
	}

	maxInst := 1
	switch {
	case opts.MaxInstances > 0:
		maxInst = opts.MaxInstances
	case opts.EnableMacOS && opts.EnableLinux:
		if availCPU >= s.MacOSCPU+s.LinuxCPU && availMem >= s.MacOSMemoryGB+s.LinuxMemoryGB {
			maxInst = 2
		}
	case opts.EnableMacOS:
		maxInst = max(1, min(availMacSlots, min(availCPU/s.MacOSCPU, availMem/s.MacOSMemoryGB)))
	case opts.EnableLinux:
		maxInst = max(1, min(2, min(availCPU/s.LinuxCPU, availMem/s.LinuxMemoryGB)))
	}
	s.Budget.MaxInstances = maxInst
	return s, nil
}

// LinuxDiskGB picks a safe sparse disk size for vzbuild given free bytes on
// the VM store volume and an optional explicit override.
func LinuxDiskGB(freeBytes uint64, requested int) (int, error) {
	const overheadGB = 3 // Ubuntu image + runner archive + seed + 1 GiB headroom
	freeGB := freeBytes >> 30
	if requested > 0 {
		diskBytes, err := vzrecipe.DiskBytes(requested)
		if err != nil {
			return 0, err
		}
		needGB := uint64(diskBytes>>30) + overheadGB // #nosec G115 -- DiskBytes guarantees 16..512 GiB.
		if freeBytes > 0 && freeGB < needGB {
			return 0, fmt.Errorf("requested %d GiB Linux disk needs ~%d GiB free; only %d GiB available", requested, needGB, freeGB)
		}
		return requested, nil
	}
	switch {
	case freeGB >= 64+overheadGB:
		return 64, nil
	case freeGB >= 48+overheadGB:
		return 48, nil
	case freeGB >= 32+overheadGB:
		return 32, nil
	case freeGB >= 24+overheadGB:
		return 24, nil
	case freeGB >= 20+overheadGB:
		return 20, nil
	case freeGB >= 16+overheadGB:
		return 16, nil
	default:
		return 0, fmt.Errorf("insufficient free disk space for a Linux ARM64 baseline (have %d GiB free, need at least 19 GiB)", freeGB)
	}
}

// Config emits a minimal, validated macOS host configuration with shared
// caching defaults intact (omitting [cache]).
func (s MacOSSizing) Config(pool Pool, id string, mac, linux *config.VZ) ([]byte, error) {
	if mac == nil && linux == nil {
		return nil, errors.New("select at least one VZ provider")
	}
	if s.Budget.MaxInstances < 1 {
		return nil, errors.New("max_instances must be positive")
	}
	c := config.Config{Providers: map[string]config.Provider{}}
	providers := make(map[string]map[string]any)
	if mac != nil {
		m := *mac
		m.GuestOS = ""
		m.CPU = s.MacOSCPU
		m.MemoryGB = s.MacOSMemoryGB
		m.HostVMLimit = s.HostVMLimit
		m.ForeignSlots = s.ForeignSlots
		c.Providers["macos"] = config.Provider{Type: "vz", VZ: &m}
	}
	if linux != nil {
		l := *linux
		l.GuestOS = "linux"
		l.CPU = s.LinuxCPU
		l.MemoryGB = s.LinuxMemoryGB
		l.HostVMLimit = 0
		l.ForeignSlots = 0
		c.Providers["linux"] = config.Provider{Type: "vz", VZ: &l}
	}
	if err := pool.Apply(&c, id); err != nil {
		return nil, err
	}
	for name, p := range c.Providers {
		vzMap := map[string]any{
			"baseline":  p.VZ.Baseline,
			"cpu":       p.VZ.CPU,
			"memory_gb": p.VZ.MemoryGB,
		}
		if p.VZ.GuestOS == "linux" {
			vzMap["guest_os"] = "linux"
			vzMap["helper"] = p.VZ.Helper
		} else {
			vzMap["host_vm_limit"] = p.VZ.HostVMLimit
			if p.VZ.ForeignSlots > 0 {
				vzMap["foreign_slots"] = p.VZ.ForeignSlots
			}
		}
		providers[name] = map[string]any{
			"type":            "vz",
			"scaleset":        p.ScaleSet,
			"scaleset_labels": p.ScaleSetLabels,
			"vz":              vzMap,
		}
	}
	var b bytes.Buffer
	err := toml.NewEncoder(&b).Encode(map[string]any{
		"github": c.GitHub,
		"budget": map[string]int{
			"max_instances":     s.Budget.MaxInstances,
			"reserve_cpu":       s.Budget.ReserveCPU,
			"reserve_memory_gb": s.Budget.ReserveMemoryGB,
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
