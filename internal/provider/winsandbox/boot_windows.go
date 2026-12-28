package winsandbox

import (
	"encoding/hex"
	"unsafe"

	"golang.org/x/sys/windows"
)

// BootIdentifier is stable across wall clock adjustments and daemon restarts.
// On an unknown layout retain every uncertain start.
func bootID() string {
	var info struct {
		BootIdentifier        [16]byte
		FirmwareType, Padding uint32
		BootFlags             uint64
	}
	var n uint32
	// #nosec G103 -- The native call populates only this fixed-size structure.
	err := windows.NtQuerySystemInformation(windows.SystemBootEnvironmentInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), &n)
	if err != nil || n != uint32(unsafe.Sizeof(info)) || info.BootIdentifier == [16]byte{} {
		return ""
	}
	return hex.EncodeToString(info.BootIdentifier[:])
}
