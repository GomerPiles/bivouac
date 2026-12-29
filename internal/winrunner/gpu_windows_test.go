//go:build windows

package winrunner

import (
	"os"
	"testing"
	"unsafe"
)

func TestGPUDescriptionABI(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 && (unsafe.Sizeof(gpuDescription{}) != 312 || unsafe.Offsetof(gpuDescription{}.Flags) != 304) {
		t.Fatal("DXGI adapter description ABI differs")
	}
}

func TestSoftwareAdapter(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		vendor, device, flags uint32
		software              bool
	}{
		{"unflagged Basic Render", 0x1414, 0x008c, 0, true},
		{"flagged Basic Render", 0x1414, 0x008c, 2, true},
		{"software flag with other bits", 0x1234, 0x5678, 3, true},
		{"different Microsoft device", 0x1414, 0x008d, 0, false},
		{"other vendor", 0x1002, 0x008c, 0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := gpuDescription{VendorID: tc.vendor, DeviceID: tc.device, Flags: tc.flags}
			if d.software() != tc.software {
				t.Errorf("software = %t, want %t", d.software(), tc.software)
			}
		})
	}
}

func TestNativeHardwareD3D12(t *testing.T) {
	if os.Getenv("BIVOUAC_D3D12_TEST") != "1" {
		t.Skip("opt-in hardware device creation")
	}
	proof, err := hardwareD3D12()
	if err != nil {
		t.Fatal(err)
	}
	if !proof.HardwareD3D12 || proof.SoftwareOnly {
		t.Fatalf("hardware D3D12 unavailable: %+v", proof)
	}
}
