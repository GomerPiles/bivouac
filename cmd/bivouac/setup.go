package main

import (
	"errors"
	"fmt"
	"io"
	"runtime"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
)

func setupCmd(args []string, out io.Writer) error {
	if runtime.GOOS != "windows" || runtime.GOARCH != "amd64" {
		return errors.New("setup requires Windows x64")
	}
	if len(args) == 0 {
		return errors.New("automatic installation is unavailable in this build. Run bivouac setup --plan to preview guest sizing")
	}
	if len(args) != 1 || args[0] != "--plan" {
		return errUsage
	}
	return previewSetup(hostinfo.Get(), out)
}

func previewSetup(host hostinfo.Info, out io.Writer) error {
	if host.CPUs <= 0 || host.MemoryBytes == 0 {
		return errors.New("could not determine host CPU count or physical memory")
	}
	budget := config.Budget{MaxInstances: 1, ReserveCPU: 4, ReserveMemoryGB: 5}
	// Match the manager's whole-GiB admission check after hardware reservations.
	gb := int(host.MemoryBytes >> 30)
	cpu := min(8, host.CPUs-budget.ReserveCPU)
	const memory = 8
	if cpu < 4 || gb-budget.ReserveMemoryGB < memory {
		return fmt.Errorf("detected %d logical CPUs and %d GiB of usable RAM. This profile needs at least %d logical CPUs and %d GiB including host reserves", host.CPUs, gb, budget.ReserveCPU+4, budget.ReserveMemoryGB+memory)
	}
	_, err := fmt.Fprintf(out, `Windows setup preview (CPU and memory only)
Host           %d logical CPUs, %d GiB usable RAM
Host reserve   %d logical CPUs, %d GiB RAM
Windows (HCS)  %d vCPUs, %d GiB RAM
Linux (Crosvm) %d vCPUs, %d GiB RAM
Scale sets     %d shared guest slot, no idle pool

No changes made. GPU, storage, virtualization and pool access are unchecked.
`, host.CPUs, gb, budget.ReserveCPU, budget.ReserveMemoryGB, cpu, memory, cpu, memory, budget.MaxInstances)
	return err
}
