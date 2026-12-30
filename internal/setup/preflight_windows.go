package setup

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"github.com/GomerPiles/bivouac/internal/driverimage"
	"github.com/GomerPiles/bivouac/internal/winhost"
	"golang.org/x/sys/windows"
)

type WindowsGuests struct {
	Windows string // "sandbox", "hcs" or empty
	Linux   bool
}

// Preflight queries only the selected guests' prerequisites without starting services.
func (g WindowsGuests) Preflight() []Check {
	checks := []Check{g.platformCheck(platformStatus, cpuHypervisorPresent(), windows.IsProcessorFeaturePresent(windows.PF_VIRT_FIRMWARE_ENABLED), cpuHypervisorInterface)}
	if g.Windows != "" {
		checks = append(checks, g.serviceCheck("vmcompute"), g.serviceCheck("hns"))
	}
	if g.Windows == "hcs" {
		checks = append(checks, g.serviceCheck("vmms"))
	}
	if g.Linux {
		ssh, scp, err := winhost.OpenSSH()
		checks = append(checks, sshCheck(err == nil && regularFile(ssh) && regularFile(scp)))
	}
	drivers, gpuErr := driverimage.Discover()
	return append(checks, gpuCheck(len(drivers), gpuErr), systemDisk())
}

func (g WindowsGuests) platformCheck(status func() whpStatus, detected, firmware bool, signature func() uint32) Check {
	if g.Linux {
		return checkPlatform(status(), detected, firmware, signature)
	}
	if detected && signature() == 0x31237648 {
		return Check{Name: "Hypervisor", Detail: "Hyper-V compatible hypervisor detected"}
	}
	c := checkPlatform(whpUnavailable, detected, firmware, signature)
	if !c.manual {
		c.repair = g.windowsFeature()
		c.Detail = c.repair + " and restart to activate the Windows hypervisor"
	}
	return c
}

func (g WindowsGuests) windowsFeature() string {
	if g.Windows == "sandbox" {
		return enableSandbox
	}
	return enableHyperV
}

type whpStatus uint8

const (
	whpUnavailable whpStatus = iota
	whpInactive
	whpActive
)

func platformStatus() whpStatus {
	proc := windows.NewLazySystemDLL("WinHvPlatform.dll").NewProc("WHvGetCapability")
	if proc.Find() != nil {
		return whpUnavailable
	}
	const hypervisorPresentCode = 0
	var capability uint64
	var written uint32
	// #nosec G103 -- WHvCapabilityCodeHypervisorPresent returns a BOOL in the capability union.
	hr, _, _ := proc.Call(hypervisorPresentCode, uintptr(unsafe.Pointer(&capability)), unsafe.Sizeof(capability), uintptr(unsafe.Pointer(&written)))
	if hr != 0 || written < 4 {
		return whpUnavailable
	}
	if capability == 0 {
		return whpInactive
	}
	return whpActive
}

func checkPlatform(platform whpStatus, detected, firmware bool, signature func() uint32) Check {
	// The Hyper-V TLFS specifies the Hv#1 interface signature for compatibility.
	if platform != whpActive && detected && !firmware && signature() != 0x31237648 {
		return Check{Name: "Hypervisor", Blocked: true, manual: true, Detail: "another hypervisor is active and Windows cannot see virtualization extensions. Enable nested virtualization on the outer host or use a physical Windows PC"}
	}
	return hypervisorCheck(platform, detected, firmware)
}

func hypervisorCheck(platform whpStatus, detected, firmware bool) Check {
	const name = "Hypervisor"
	if platform == whpActive {
		return Check{Name: name, Detail: "Windows Hypervisor Platform reports an active hypervisor"}
	}
	// PF_VIRT_FIRMWARE_ENABLED also depends on OS visibility. A running
	// hypervisor can hide the CPU feature even with virtualization enabled.
	if !detected && !firmware {
		return Check{Name: name, Blocked: true, manual: true, Detail: "cannot confirm CPU virtualization in Windows. Check BIOS/UEFI via Settings > System > Recovery > Advanced startup > Restart now, then Troubleshoot > Advanced options > UEFI Firmware Settings > Restart. Enable AMD SVM Mode or Intel VT-x if disabled, save and rerun bivouac setup"}
	}
	detail := "firmware virtualization available. "
	if detected {
		detail = "hypervisor detected. "
	}
	if platform == whpInactive {
		detail += "Windows Hypervisor Platform reports no active Windows hypervisor. Check Hyper-V and restart"
	} else {
		detail += "Windows Hypervisor Platform API unavailable. Check the Windows feature and restart"
	}
	return Check{Name: name, Detail: detail, Blocked: true, repair: enableWHP}
}

func (g WindowsGuests) serviceCheck(name string) Check {
	state, err := serviceState(name)
	return g.describeService(name, state, err)
}

func serviceState(name string) (uint32, error) {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseServiceHandle(manager) }()
	key, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	handle, err := windows.OpenService(manager, key, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseServiceHandle(handle) }()
	var status windows.SERVICE_STATUS
	err = windows.QueryServiceStatus(handle, &status)
	return status.CurrentState, err
}

func (g WindowsGuests) describeService(name string, state uint32, err error) Check {
	switch {
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		return Check{Name: name, Detail: "service missing. " + g.windowsFeature() + " and restart", Blocked: true, repair: g.windowsFeature()}
	case err != nil:
		return Check{Name: name, Detail: "cannot query service status. Check service permissions", Blocked: true}
	case state == windows.SERVICE_STOPPED:
		return Check{Name: name, Detail: "start this service before running Windows guests", Blocked: true, repair: "Start " + name}
	case state != windows.SERVICE_RUNNING:
		return Check{Name: name, Detail: "service is transitioning or paused. Wait for it to run and retry", Blocked: true}
	default:
		return Check{Name: name, Detail: "service running"}
	}
}

func regularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}

func sshCheck(installed bool) Check {
	if !installed {
		return Check{Name: "OpenSSH", Detail: "install OpenSSH Client in Windows Optional features", Blocked: true, repair: installOpenSSH}
	}
	return Check{Name: "OpenSSH", Detail: "system ssh and scp found"}
}

func gpuCheck(count int, err error) Check {
	if err != nil || count == 0 {
		return Check{Name: "GPU", Detail: "cannot resolve physical display drivers. Check the vendor driver in Device Manager", Blocked: true}
	}
	return Check{Name: "GPU", Detail: "physical display drivers found, guest acceleration untested"}
}

// The user may place images and overlays on separate volumes.
func systemDisk() Check {
	const name = "Windows disk"
	unknown := Check{Name: name, Detail: "free space unknown. Check storage on the selected image and guest volumes"}
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return unknown
	}
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return unknown
	}
	var available uint64
	if windows.GetDiskFreeSpaceEx(path, &available, nil, nil) != nil {
		return unknown
	}
	return Check{Name: name, Detail: fmt.Sprintf("%d GiB free, image and guest storage requirements unchecked", available>>30)}
}
