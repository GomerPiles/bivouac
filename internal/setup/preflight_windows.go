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

// Preflight queries local prerequisites without starting services or guests.
func Preflight() []Check {
	ssh, scp, err := winhost.OpenSSH()
	drivers, gpuErr := driverimage.Discover()
	return []Check{
		hypervisorCheck(hypervisorPresent(), windows.IsProcessorFeaturePresent(windows.PF_VIRT_FIRMWARE_ENABLED)),
		serviceCheck("vmcompute"),
		serviceCheck("hns"),
		sshCheck(err == nil && regularFile(ssh) && regularFile(scp)),
		gpuCheck(len(drivers), gpuErr),
		systemDisk(),
	}
}

func hypervisorPresent() bool {
	proc := windows.NewLazySystemDLL("WinHvPlatform.dll").NewProc("WHvGetCapability")
	if proc.Find() != nil {
		return false
	}
	const hypervisorPresentCode = 0
	var capability uint64
	var written uint32
	// #nosec G103 -- WHvCapabilityCodeHypervisorPresent returns a BOOL in the capability union.
	hr, _, _ := proc.Call(hypervisorPresentCode, uintptr(unsafe.Pointer(&capability)), unsafe.Sizeof(capability), uintptr(unsafe.Pointer(&written)))
	return hr == 0 && written >= 4 && capability != 0
}

func hypervisorCheck(present, firmware bool) Check {
	const name = "Hypervisor"
	if present {
		return Check{Name: name, Detail: "Windows Hypervisor Platform reports an active hypervisor"}
	}
	detail := "Hyper-V and Windows Hypervisor Platform"
	if !firmware {
		detail = "CPU virtualization in firmware, " + detail
	}
	return Check{Name: name, Detail: "cannot confirm an active hypervisor. Check " + detail + " and restart after changes", Blocked: true, repair: enableVirtualization}
}

func serviceCheck(name string) Check {
	state, err := serviceState(name)
	return describeService(name, state, err)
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

func describeService(name string, state uint32, err error) Check {
	switch {
	case errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST):
		return Check{Name: name, Detail: "service missing. Enable Hyper-V and restart", Blocked: true, repair: enableVirtualization}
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
