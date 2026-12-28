package wsb

import (
	"context"
	"path/filepath"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// WatchWindow follows the desktop client only during connect and stop. It can
// show itself several times during either transition. Let users restore it
// during a job. A changed Store client should leave the window visible.
func WatchWindow(ctx context.Context, id, mode string) func() {
	if _, err := normalizeID(id); err != nil || (mode != "minimized" && mode != "hidden") {
		return func() {}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	done := make(chan struct{})
	go func() {
		defer close(done)
		watchSession(ctx, id, mode)
	}()
	return func() {
		cancel()
		<-done
	}
}

func watchSession(ctx context.Context, id, mode string) {
	user := windows.NewLazySystemDLL("user32.dll")
	find := user.NewProc("FindWindowExW")
	exists := user.NewProc("IsWindow")
	iconic := user.NewProc("IsIconic")
	show := user.NewProc("ShowWindowAsync")
	class, _ := windows.UTF16PtrFromString("WinUIDesktopWin32WindowClass")
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	var hwnd uintptr
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		if valid, _, _ := exists.Call(hwnd); valid == 0 {
			hwnd = 0
			for ctx.Err() == nil {
				hwnd, _, _ = find.Call(0, hwnd, uintptr(unsafe.Pointer(class)), 0) // #nosec G103 -- NUL-terminated class name for this call.
				if hwnd == 0 || windows.IsWindowVisible(windows.HWND(hwnd)) && ownsWindow(windows.HWND(hwnd), id) {
					break
				}
			}
		}
		if hwnd == 0 || !windows.IsWindowVisible(windows.HWND(hwnd)) {
			continue
		}
		cmd := uintptr(windows.SW_HIDE)
		if mode == "minimized" {
			if minimized, _, _ := iconic.Call(hwnd); minimized != 0 {
				continue
			}
			cmd = windows.SW_SHOWMINNOACTIVE
		}
		if !ownsWindow(windows.HWND(hwnd), id) {
			hwnd = 0
			continue
		}
		_, _, _ = show.Call(hwnd, cmd)
	}
}

func ownsWindow(hwnd windows.HWND, id string) bool {
	var pid uint32
	if _, err := windows.GetWindowThreadProcessId(hwnd, &pid); err != nil {
		return false
	}
	process, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return false
	}
	defer func() { _ = windows.CloseHandle(process) }()
	var path [1024]uint16
	size := uint32(len(path))
	if windows.QueryFullProcessImageName(process, 0, &path[0], &size) != nil ||
		!strings.EqualFold(filepath.Base(windows.UTF16ToString(path[:size])), "WindowsSandboxRemoteSession.exe") {
		return false
	}
	// The CLI launches a separate process. Only its exact --id argument
	// ties this window to the guest named in the provider's ownership record.
	var info struct {
		line windows.NTUnicodeString
		text [2048]uint16
	}
	var n uint32
	err = windows.NtQueryInformationProcess(process, windows.ProcessCommandLineInformation, unsafe.Pointer(&info), uint32(unsafe.Sizeof(info)), &n) // #nosec G103 -- bounded, caller-owned output buffer.
	if err != nil || info.line.Buffer != &info.text[0] || info.line.Length%2 != 0 || int(info.line.Length)/2 > len(info.text) {
		return false
	}
	if !matchesSession(windows.UTF16ToString(info.text[:info.line.Length/2]), id) {
		return false
	}
	var owner uint32
	_, err = windows.GetWindowThreadProcessId(hwnd, &owner)
	return err == nil && owner == pid
}

func matchesSession(line, id string) bool {
	args, err := windows.DecomposeCommandLine(line)
	return err == nil && len(args) == 3 && args[1] == "--id" && strings.EqualFold(args[2], id)
}
