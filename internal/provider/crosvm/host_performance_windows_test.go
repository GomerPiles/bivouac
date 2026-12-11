//go:build windows

package crosvm

import (
	"os"
	"os/exec"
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

// A fresh goroutine starts with a small stack, so the first native query grows
// it. Stack buffers passed to the kernel as bare uintptrs would then be filled
// in their stale copy and read back empty.
func TestHostPerformanceJobQueriesSurviveStackGrowth(t *testing.T) {
	if os.Getenv("BIVOUAC_HOST_PERF_CHILD") == "1" {
		time.Sleep(30 * time.Second)
		return
	}
	api, ok := loadHostThreadAPI()
	if !ok {
		t.Skip("thread accounting API unavailable")
	}
	h, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Skip("temporary job object unavailable")
	}
	defer func() { _ = windows.CloseHandle(h) }()
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
	// #nosec G103 -- Fixed Win32 limit structure.
	if _, err := windows.SetInformationJobObject(h, windows.JobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		t.Skip("temporary job limits unavailable")
	}
	// #nosec G702 -- Re-runs this test binary as a fixed sleeping helper.
	child := exec.Command(os.Args[0], "-test.run=^TestHostPerformanceJobQueriesSurviveStackGrowth$")
	child.Env = append(os.Environ(), "BIVOUAC_HOST_PERF_CHILD=1")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	// #nosec G115 -- Windows process IDs are 32-bit.
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(child.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = windows.CloseHandle(process) }()
	if err := windows.AssignProcessToJobObject(h, process); err != nil {
		t.Skip("child could not join the temporary job")
	}
	job := hostJobAccess{handle: h}
	type result struct {
		threads int
		job     bool
	}
	done := make(chan result)
	for range 4 {
		go func() {
			threads := api.jobThreads(t.Context(), &job)
			done <- result{threads: len(threads), job: readHostJob(&job) != nil}
		}()
		if r := <-done; r.threads == 0 || !r.job {
			t.Fatalf("first query on a fresh goroutine lost its output: %+v", r)
		}
	}
}
