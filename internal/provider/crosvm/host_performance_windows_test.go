//go:build windows

package crosvm

import (
	"runtime"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestHostPerformanceNativeThreadCounters(t *testing.T) {
	api, ok := loadHostThreadAPI()
	setName := windows.NewLazySystemDLL("kernel32.dll").NewProc("SetThreadDescription")
	if !ok || setName.Find() != nil {
		t.Skip("thread description or accounting API unavailable")
	}
	// Sample the test process directly. Assigning it to a new job is
	// irreversible and can conflict with the test runner's enclosing job.
	// The runtime retires this dedicated OS thread when the test returns.
	runtime.LockOSThread()
	name, err := windows.UTF16PtrFromString("blockingPool-test")
	if err != nil {
		t.Fatal(err)
	}
	// #nosec G103 -- SetThreadDescription reads this NUL-terminated UTF-16 name.
	hr, _, _ := setName.Call(uintptr(windows.CurrentThread()), uintptr(unsafe.Pointer(name)))
	if hr&0x80000000 != 0 {
		t.Skip("test thread could not be named")
	}
	thread := windows.GetCurrentThreadId()
	pids := map[uint32]struct{}{windows.GetCurrentProcessId(): {}}
	start := time.Now()
	before := api.processThreads(t.Context(), pids)
	var key threadKey
	for k := range before {
		if k.id == thread {
			key = k
			break
		}
	}
	if key.created == 0 || before[key].class != threadBlock {
		t.Fatal("native snapshot did not classify the named test thread")
	}
	until := time.Now().Add(250 * time.Millisecond)
	for time.Now().Before(until) {
	}
	after := api.processThreads(t.Context(), pids)
	elapsed := time.Since(start).Seconds()
	delta, ok := after[key].cpu.delta(before[key].cpu)
	if after[key].class != threadBlock || !ok || delta <= 0 {
		t.Fatal("native thread counters did not advance")
	}
	block := threadShares(before, after, elapsed)[threadBlock]
	if !block.observed || block.busiest <= 0 || block.busiest > 100 || block.total < block.busiest {
		t.Fatalf("native CPU shares are inconsistent: %+v", block)
	}
}

func TestHostPerformanceNativeJobAccounting(t *testing.T) {
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Skip("temporary job object unavailable")
	}
	defer func() { _ = windows.CloseHandle(h) }()
	job := hostJobAccess{handle: h}
	if counters := readHostJob(&job); counters == nil || *counters != (jobCounters{}) {
		t.Fatal("empty native job did not return zero accounting counters")
	}
}
