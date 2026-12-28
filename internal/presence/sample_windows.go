//go:build windows

package presence

import (
	"context"
	"encoding/binary"
	"errors"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	wtsCurrentServerHandle = uintptr(0)
	wtsCurrentSession      = uintptr(^uint32(0)) // (DWORD)-1
	wtsSessionInfoEx       = uintptr(25)
	wtsDisconnected        = int32(4)
	wtsSessionStateLock    = int32(0)
	wtsSessionStateUnlock  = int32(1)
	wtsSessionStateUnknown = int32(-1)
	wtsInfoExHeaderSize    = 20 // Level(4) + 8-byte union alignment pad(4) + SessionId(4) + SessionState(4) + SessionFlags(4)
	qunsNotPresent         = uint32(1)
	qunsBusy               = uint32(2)
	qunsRunningD3DFullScrn = uint32(3)
	qunsPresentationMode   = uint32(4)
)

// windowsSampler queries Win32 input idle time, WTS session lock state, and
// Shell notification state using absolute system DLL paths, with no mutable
// globals or cgo.
type windowsSampler struct{}

// NewSampler returns the Windows interactive presence sampler.
func NewSampler() (Sampler, error) { return windowsSampler{}, nil }

func (windowsSampler) Sample(ctx context.Context) (Sample, error) {
	if err := ctx.Err(); err != nil {
		return Sample{}, err
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return Sample{}, errors.New("windows system directory unavailable")
	}

	var out Sample
	idle, idleErr := readIdle(system)
	if idleErr == nil {
		out.Idle = idle
		out.IdleKnown = true
	}

	locked, lockKnown, lockErr := readSessionLocked(system)
	if lockKnown {
		out.Locked = locked
	}

	if quns, err := readNotificationState(system); err == nil {
		lockedFallback, busy, reason := classifyNotificationState(quns)
		if !lockKnown && lockedFallback {
			out.Locked = true
			lockKnown = true
		}
		if !out.Locked && busy {
			out.Busy = true
			out.BusyReason = reason
		}
	}

	if !out.IdleKnown && !lockKnown {
		if idleErr != nil {
			return Sample{}, idleErr
		}
		if lockErr != nil {
			return Sample{}, lockErr
		}
		return Sample{}, errors.New("windows presence state unavailable")
	}
	return out, nil
}

func readIdle(system string) (time.Duration, error) {
	user32, err := windows.LoadDLL(filepath.Join(system, "user32.dll"))
	if err != nil {
		return 0, errors.New("user32.dll unavailable")
	}
	defer func() { _ = user32.Release() }()
	lastInputProc, err := user32.FindProc("GetLastInputInfo")
	if err != nil {
		return 0, errors.New("GetLastInputInfo unavailable")
	}

	kernel32, err := windows.LoadDLL(filepath.Join(system, "kernel32.dll"))
	if err != nil {
		return 0, errors.New("kernel32.dll unavailable")
	}
	defer func() { _ = kernel32.Release() }()
	tickProc, err := kernel32.FindProc("GetTickCount")
	if err != nil {
		return 0, errors.New("GetTickCount unavailable")
	}

	var info struct {
		Size uint32
		Time uint32
	}
	info.Size = uint32(unsafe.Sizeof(info))
	// #nosec G103 -- Fixed-layout LASTINPUTINFO buffer lives through the synchronous native call.
	ok, _, _ := lastInputProc.Call(uintptr(unsafe.Pointer(&info)))
	if ok == 0 {
		return 0, errors.New("GetLastInputInfo failed")
	}
	nowTick, _, _ := tickProc.Call()
	return idleDuration(uint32(nowTick), info.Time), nil // #nosec G115 -- GetTickCount returns a 32-bit DWORD matching LASTINPUTINFO.dwTime.
}

// idleDuration computes elapsed time between two 32-bit GetTickCount values,
// handling the 49.7-day unsigned rollover cleanly.
func idleDuration(nowTick, lastInputTick uint32) time.Duration {
	return time.Duration(nowTick-lastInputTick) * time.Millisecond
}

func readSessionLocked(system string) (locked, known bool, err error) {
	wts, err := windows.LoadDLL(filepath.Join(system, "wtsapi32.dll"))
	if err != nil {
		return false, false, errors.New("wtsapi32.dll unavailable")
	}
	defer func() { _ = wts.Release() }()
	queryProc, err := wts.FindProc("WTSQuerySessionInformationW")
	if err != nil {
		return false, false, errors.New("WTSQuerySessionInformationW unavailable")
	}
	freeProc, err := wts.FindProc("WTSFreeMemory")
	if err != nil {
		return false, false, errors.New("WTSFreeMemory unavailable")
	}

	var buf *byte
	var bytesReturned uint32
	// #nosec G103 -- Output buffer pointer and byte count live through the synchronous native call.
	ok, _, _ := queryProc.Call(
		wtsCurrentServerHandle,
		wtsCurrentSession,
		wtsSessionInfoEx,
		uintptr(unsafe.Pointer(&buf)),
		uintptr(unsafe.Pointer(&bytesReturned)),
	)
	if ok == 0 || buf == nil {
		return false, false, errors.New("WTSQuerySessionInformationW failed")
	}
	// #nosec G103 -- WTSQuerySessionInformationW owns this allocation; WTSFreeMemory releases it.
	defer func() { _, _, _ = freeProc.Call(uintptr(unsafe.Pointer(buf))) }()
	if bytesReturned < wtsInfoExHeaderSize {
		return false, false, errors.New("truncated WTSINFOEXW response")
	}
	// #nosec G103 -- Length validated against wtsInfoExHeaderSize before copying header bytes.
	header := unsafe.Slice(buf, wtsInfoExHeaderSize)
	return parseWTSInfoEx(header)
}

// parseWTSInfoEx extracts lock state from the fixed prefix of WTSINFOEXW.
// WTSINFOEX_LEVEL1_W contains LARGE_INTEGER fields, so MSVC aligns the union
// to 8 bytes, placing 4 bytes of padding after DWORD Level:
//
//	offset  0: Level (uint32, must be 1)
//	offset  4: padding (uint32)
//	offset  8: SessionId (uint32)
//	offset 12: SessionState (int32, WTS_CONNECTSTATE_CLASS)
//	offset 16: SessionFlags (int32, WTS_SESSIONSTATE_*)
func parseWTSInfoEx(data []byte) (locked, known bool, err error) {
	if len(data) < wtsInfoExHeaderSize {
		return false, false, errors.New("truncated WTSINFOEXW buffer")
	}
	level := binary.LittleEndian.Uint32(data[0:4])
	if level != 1 {
		return false, false, errors.New("unexpected WTSINFOEXW level")
	}
	state := int32(binary.LittleEndian.Uint32(data[12:16])) // #nosec G115 -- Bit-exact little-endian int32 from Win32 WTS_CONNECTSTATE_CLASS.
	flags := int32(binary.LittleEndian.Uint32(data[16:20])) // #nosec G115 -- Bit-exact little-endian int32 from Win32 SessionFlags.
	if state == wtsDisconnected {
		return true, true, nil
	}
	switch flags {
	case wtsSessionStateLock:
		return true, true, nil
	case wtsSessionStateUnlock:
		return false, true, nil
	case wtsSessionStateUnknown:
		return false, false, nil
	default:
		return false, false, nil
	}
}

func readNotificationState(system string) (uint32, error) {
	shell, err := windows.LoadDLL(filepath.Join(system, "shell32.dll"))
	if err != nil {
		return 0, errors.New("shell32.dll unavailable")
	}
	defer func() { _ = shell.Release() }()
	proc, err := shell.FindProc("SHQueryUserNotificationState")
	if err != nil {
		return 0, errors.New("SHQueryUserNotificationState unavailable")
	}
	var state uint32
	// #nosec G103 -- Fixed uint32 output lives through the synchronous native call.
	hr, _, _ := proc.Call(uintptr(unsafe.Pointer(&state)))
	if hr != 0 {
		return 0, errors.New("SHQueryUserNotificationState failed")
	}
	return state, nil
}

func classifyNotificationState(state uint32) (lockedFallback, busy bool, reason string) {
	switch state {
	case qunsNotPresent:
		return true, false, ""
	case qunsBusy:
		return false, true, "fullscreen app"
	case qunsRunningD3DFullScrn:
		return false, true, "fullscreen D3D app"
	case qunsPresentationMode:
		return false, true, "presentation mode"
	default:
		return false, false, ""
	}
}
