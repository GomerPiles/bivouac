package winsandbox

import (
	"fmt"

	"github.com/GomerPiles/bivouac/internal/provider"
)

// Pool is a host kernel pool reading. Each sandbox session leaks kernel pool
// until the host reboots.
type Pool struct {
	KernelBytes   uint64 // paged plus nonpaged
	PhysicalBytes uint64
}

// Percent is kernel pool as a percentage of physical memory.
func (p Pool) Percent() float64 { return 100 * float64(p.KernelBytes) / float64(p.PhysicalBytes) }

// Limits are kernel pool thresholds in percent of physical memory.
type Limits struct {
	WarnPercent, LimitPercent int
}

// Admit warns above WarnPercent and blocks above LimitPercent.
func (l Limits) Admit(pool Pool) provider.Admission {
	if pool.PhysicalBytes == 0 {
		return provider.Admission{Blocked: true, Reason: "kernel pool reading reports no physical memory"}
	}
	used := pool.Percent()
	switch {
	case used > float64(l.LimitPercent):
		return provider.Admission{Blocked: true, Reason: fmt.Sprintf("kernel pool is %.1f%% of physical memory, above the %d%% limit; only a host reboot reclaims it", used, l.LimitPercent)}
	case used > float64(l.WarnPercent):
		return provider.Admission{Reason: fmt.Sprintf("kernel pool is %.1f%% of physical memory, above the %d%% warning threshold", used, l.WarnPercent)}
	}
	return provider.Admission{}
}
