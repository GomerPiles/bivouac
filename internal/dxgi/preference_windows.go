package dxgi

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// Preferred returns the first eligible adapter in Windows high-performance
// order. Keep the caller's stable first choice if DXGI cannot rank the list.
func Preferred(names []string) int {
	ids := make(map[windows.LUID]int)
	for i, name := range names {
		if id, ok := interfaceID(name); ok {
			if _, exists := ids[id]; !exists {
				ids[id] = i
			}
		}
	}
	choice := 0
	_ = Visit(true, func(_ *Object, d *Description) bool {
		if d != nil {
			if i, ok := ids[d.LUID]; ok {
				choice = i
				return true
			}
		}
		return false
	})
	return choice
}

// Match the opaque GPU-PV interface by LUID, even for identical PCI models.
func interfaceID(name string) (windows.LUID, bool) {
	dll := windows.NewLazySystemDLL("gdi32.dll")
	open := dll.NewProc("D3DKMTOpenAdapterFromDeviceName")
	closeAdapter := dll.NewProc("D3DKMTCloseAdapter")
	path, err := windows.UTF16PtrFromString(name)
	if err != nil || open.Find() != nil || closeAdapter.Find() != nil {
		return windows.LUID{}, false
	}
	data := struct {
		name   *uint16
		handle uint32
		luid   windows.LUID
	}{name: path}
	// #nosec G103 -- D3DKMT_OPENADAPTERFROMDEVICENAME returns a handle and LUID.
	status, _, _ := open.Call(uintptr(unsafe.Pointer(&data)))
	if result(status) != 0 {
		return windows.LUID{}, false
	}
	// #nosec G103 -- D3DKMT_CLOSEADAPTER contains only the handle.
	_, _, _ = closeAdapter.Call(uintptr(unsafe.Pointer(&data.handle)))
	return data.luid, true
}
