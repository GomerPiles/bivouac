// Package dxgi enumerates Windows graphics adapters and their local identities.
package dxgi

import (
	"errors"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type Object struct{ methods *[30]uintptr }
type Description struct {
	Name                                          [128]uint16
	VendorID, DeviceID, SubSysID, Revision        uint32
	DedicatedVideo, DedicatedSystem, SharedSystem uintptr
	LUID                                          windows.LUID
	Flags                                         uint32
}

func (o *Object) Release() {
	if o != nil {
		// #nosec G103 -- IUnknown::Release is slot 2.
		_, _, _ = syscall.SyscallN(o.methods[2], uintptr(unsafe.Pointer(o)))
	}
}

func result(hr uintptr) uint32 { return uint32(hr & 0xffffffff) }

// Visit lends each adapter to visit until it returns true. A nil description
// means GetDesc1 failed for that adapter. Other adapters may still be usable.
func Visit(highPerformance bool, visit func(*Object, *Description) bool) error {
	create := windows.NewLazySystemDLL("dxgi.dll").NewProc("CreateDXGIFactory1")
	if create.Find() != nil {
		return errors.New("DXGI unavailable")
	}
	iid := "{770aae78-f26f-4dba-a829-253c83d1b387}"
	if highPerformance {
		iid = "{c1b6694f-ff09-44a9-b03c-77900a0a1d17}"
	}
	factoryID, err := windows.GUIDFromString(iid)
	if err != nil {
		return err
	}
	adapterID, err := windows.GUIDFromString("{29038f61-3839-4626-91fd-086879011a05}")
	if err != nil {
		return err
	}
	var factory *Object
	// #nosec G103 -- CreateDXGIFactory1 takes a GUID and a COM output pointer.
	hr, _, _ := create.Call(uintptr(unsafe.Pointer(&factoryID)), uintptr(unsafe.Pointer(&factory)))
	if result(hr) != 0 || factory == nil {
		return errors.New("DXGI factory unavailable")
	}
	defer factory.Release()
	for index := uintptr(0); index < 32; index++ {
		var adapter *Object
		if highPerformance {
			// #nosec G103 -- IDXGIFactory6::EnumAdapterByGpuPreference, DXGI_GPU_PREFERENCE_HIGH_PERFORMANCE.
			hr, _, _ = syscall.SyscallN(factory.methods[29], uintptr(unsafe.Pointer(factory)), index, 2, uintptr(unsafe.Pointer(&adapterID)), uintptr(unsafe.Pointer(&adapter)))
		} else {
			// #nosec G103 -- IDXGIFactory1::EnumAdapters1.
			hr, _, _ = syscall.SyscallN(factory.methods[12], uintptr(unsafe.Pointer(factory)), index, uintptr(unsafe.Pointer(&adapter)))
		}
		if result(hr) == 0x887a0002 {
			break
		}
		if result(hr) != 0 || adapter == nil {
			return errors.New("DXGI adapter enumeration failed")
		}
		var d Description
		// #nosec G103 -- IDXGIAdapter1::GetDesc1 writes DXGI_ADAPTER_DESC1.
		hr, _, _ = syscall.SyscallN(adapter.methods[10], uintptr(unsafe.Pointer(adapter)), uintptr(unsafe.Pointer(&d)))
		desc := &d
		if result(hr) != 0 {
			desc = nil
		}
		done := visit(adapter, desc)
		adapter.Release()
		if done {
			break
		}
	}
	return nil
}
