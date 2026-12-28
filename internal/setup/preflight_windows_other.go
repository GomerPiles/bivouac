//go:build windows && !amd64

package setup

func cpuHypervisorPresent() bool { return false }

func cpuHypervisorInterface() uint32 { return 0 }
