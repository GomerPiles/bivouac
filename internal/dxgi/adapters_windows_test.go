package dxgi

import (
	"os"
	"testing"
	"unsafe"
)

func TestABI(t *testing.T) {
	if unsafe.Sizeof(uintptr(0)) == 8 && (unsafe.Sizeof(Description{}) != 312 || unsafe.Offsetof(Description{}.Flags) != 304) {
		t.Fatal("DXGI adapter description ABI differs")
	}
	hr := uint64(0xffffffff887a0002)
	if result(uintptr(hr)) != 0x887a0002 {
		t.Fatal("sign-extended HRESULT")
	}
}

func TestNativePreference(t *testing.T) {
	pin := os.Getenv("BIVOUAC_LAB_GPU_INTERFACE")
	if os.Getenv("BIVOUAC_GPU_INVENTORY_TEST") != "1" || pin == "" {
		t.Skip("opt-in Hyper-V adapter mapping")
	}
	if Preferred([]string{"unavailable", pin}) != 1 {
		t.Fatal("DXGI did not match Hyper-V interface")
	}
}
