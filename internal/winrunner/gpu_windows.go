//go:build windows

package winrunner

import (
	"errors"
	"unsafe"

	"github.com/GomerPiles/bivouac/internal/dxgi"
	"golang.org/x/sys/windows"
)

func software(d *dxgi.Description) bool {
	// GPU-PV can expose Basic Render twice, once without DXGI_ADAPTER_FLAG_SOFTWARE.
	// Both entries accept D3D12CreateDevice.
	return d.Flags&2 != 0 || (d.VendorID == 0x1414 && d.DeviceID == 0x008c)
}

// GPUProof is the guest's interactive-session result. The agent discards
// stderr, so an expected refusal must travel in the bounded reply.
type GPUProof struct {
	HardwareD3D12 bool `json:"hardware_d3d12"`
	SoftwareOnly  bool `json:"software_only"`
}

func hardwareD3D12() (GPUProof, error) {
	d3d := windows.NewLazySystemDLL("d3d12.dll").NewProc("D3D12CreateDevice")
	if d3d.Find() != nil {
		return GPUProof{}, errors.New("hardware D3D12 APIs unavailable")
	}
	deviceID, err := windows.GUIDFromString("{189819f1-1db6-4b57-be54-1821339b85f7}")
	if err != nil {
		return GPUProof{}, err
	}
	var proof GPUProof
	var sawSoftware, other bool
	err = dxgi.Visit(false, func(adapter *dxgi.Object, d *dxgi.Description) bool {
		if d == nil {
			other = true
			return false
		}
		if software(d) {
			sawSoftware = true
			return false
		}
		other = true
		var device *dxgi.Object
		// #nosec G103 -- Documented D3D12CreateDevice ABI, minimum feature level 11.0.
		created, _, _ := d3d.Call(uintptr(unsafe.Pointer(adapter)), 0xb000, uintptr(unsafe.Pointer(&deviceID)), uintptr(unsafe.Pointer(&device)))
		device.Release()
		proof.HardwareD3D12 = created&0xffffffff == 0 && device != nil
		return proof.HardwareD3D12
	})
	proof.SoftwareOnly = sawSoftware && !other
	return proof, err
}
