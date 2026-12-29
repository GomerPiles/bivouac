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
	wtsNoActiveConsole     = ^uint32(0)          // 0xFFFFFFFF
	wtsSessionInfoEx       = uintptr(25)
	wtsDisconnected        = int32(4)
	wtsSessionStateLock    = int32(0)
	wtsSessionStateUnlock  = int32(1)
	wtsSessionStateUnknown = int32(-1)
	wtsInfoExHeaderSize    = 20 // Level(4) + 8-byte union alignment pad(4) + SessionId(4) + SessionState(4) + SessionFlags(4)
	qunsBusy               = uint32(2)
	qunsRunningD3DFullScrn = uint32(3)
	qunsPresentationMode   = uint32(4)
)

// windowsSampler queries Win32 console ownership, input idle time, WTS session
// lock state, and Shell notification state using absolute system DLL paths,
// with no mutable globals or cgo.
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

	// Verify this process belongs to the active physical console session.
	// GetLastInputInfo and WTS_CURRENT_SESSION describe only the calling
	// session; during Fast User Switching, another user may be active on the
	// console while this session is disconnected or idle.
	selfSession, consoleSession, err := readConsoleSessionIDs(system)
	if err != nil {
		return Sample{}, err
	}
	if owns, reason := classifyConsoleOwnership(selfSession, consoleSession); !owns {
		return Sample{
			LockedKnown: true,
			Locked:      false,
			BusyKnown:   true,
			Busy:        true,
			BusyReason:  reason,
		}, nil
	}

	var out Sample
	idle, idleErr := readIdle(system)
	if idleErr == nil {
		out.Idle = idle
		out.IdleKnown = true
	} else {
		out.ProbeErrors = append(out.ProbeErrors, idleErr.Error())
	}

	locked, lockKnown, lockErr := readSessionLocked(system)
	switch {
	case lockKnown:
		out.Locked = locked
		out.LockedKnown = true
	case lockErr != nil:
		out.ProbeErrors = append(out.ProbeErrors, lockErr.Error())
	default:
		out.ProbeErrors = append(out.ProbeErrors, "WTS session lock state unknown")
	}

	quns, qunsErr := readNotificationState(system)
	if qunsErr == nil {
		out.BusyKnown = true
		busy, reason := classifyNotificationState(quns)
		if (!out.LockedKnown || !out.Locked) && busy {
			out.Busy = true
			out.BusyReason = reason
		}
	} else {
		out.ProbeErrors = append(out.ProbeErrors, qunsErr.Error())
	}

	if !out.IdleKnown && !out.LockedKnown && !out.BusyKnown {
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

func readConsoleSessionIDs(system string) (selfSession, consoleSession uint32, err error) {
	kernel32, err := windows.LoadDLL(filepath.Join(system, "kernel32.dll"))
	if err != nil {
		return 0, 0, errors.New("kernel32.dll unavailable")
	}
	defer func() { _ = kernel32.Release() }()
	activeProc, err := kernel32.FindProc("WTSGetActiveConsoleSessionId")
	if err != nil {
		return 0, 0, errors.New("WTSGetActiveConsoleSessionId unavailable")
	}
	pidToSessionProc, err := kernel32.FindProc("ProcessIdToSessionId")
	if err != nil {
		return 0, 0, errors.New("ProcessIdToSessionId unavailable")
	}
	pid := windows.GetCurrentProcessId()
	// #nosec G103 -- Fixed uint32 output lives through the synchronous native call.
	ok, _, _ := pidToSessionProc.Call(uintptr(pid), uintptr(unsafe.Pointer(&selfSession)))
	if ok == 0 {
		return 0, 0, errors.New("ProcessIdToSessionId failed")
	}
	rawConsole, _, _ := activeProc.Call()
	return selfSession, uint32(rawConsole), nil // #nosec G115 -- WTSGetActiveConsoleSessionId returns a 32-bit DWORD session ID.
}

func classifyConsoleOwnership(selfSession, consoleSession uint32) (owns bool, reason string) {
	if consoleSession == wtsNoActiveConsole {
		return false, "no active console session"
	}
	if selfSession != consoleSession {
		return false, "another console session active"
	}
	return true, ""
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
//
// A disconnected session is never treated as locked: Fast User Switching
// disconnects the calling session while another user uses the console.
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
		return false, false, errors.New("session is disconnected")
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

// classifyNotificationState maps SHQueryUserNotificationState to non-input
// busy states. QUNS_NOT_PRESENT is intentionally not used to infer a locked
// screen because Windows also returns it for an unlocked screen saver.
func classifyNotificationState(state uint32) (busy bool, reason string) {
	switch state {
	case qunsBusy:
		return true, "fullscreen app"
	case qunsRunningD3DFullScrn:
		return true, "fullscreen D3D app"
	case qunsPresentationMode:
		return true, "presentation mode"
	default:
		return false, ""
	}
}
