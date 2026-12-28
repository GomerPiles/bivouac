package setup

// The Hyper-V TLFS defines CPUID.01h.ECX[31] independently of whether
// the Windows Hypervisor Platform API is installed.
func cpuHypervisorPresent() bool

func cpuHypervisorInterface() uint32
