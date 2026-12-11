//go:build windows

package crosvm

import (
	"context"
	"errors"
	"math"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The sampler borrows the supervisor's job only for bounded kernel queries.
// It owns no extra job handle that could keep a kill-on-close job alive.
type hostJobAccess struct {
	mu     sync.Mutex
	handle windows.Handle
}

func (j *hostJobAccess) disable() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.handle = 0
}

// query fills output through LazyProc.Call, whose uintptr arguments keep the
// buffer on the heap. The x/sys wrapper takes a bare uintptr instead: a stack
// buffer then moves when the call grows the stack, and the kernel writes into
// the stale copy.
func (j *hostJobAccess) query(class uint32, output unsafe.Pointer, size uint32, returned *uint32) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handle == 0 {
		return false
	}
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("QueryInformationJobObject")
	// #nosec G103 -- Output is a fixed Win32 structure supplied by the caller.
	ok, _, _ := proc.Call(uintptr(j.handle), uintptr(class), uintptr(output), uintptr(size), uintptr(unsafe.Pointer(returned)))
	return ok != 0
}

func (j *hostJobAccess) contains(proc *windows.LazyProc, process windows.Handle) bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handle == 0 {
		return false
	}
	var inJob int32
	// #nosec G103 -- IsProcessInJob fills a Win32 BOOL.
	ok, _, _ := proc.Call(uintptr(process), uintptr(j.handle), uintptr(unsafe.Pointer(&inJob)))
	return ok != 0 && inJob != 0
}

type hostThreadAPI struct {
	times, description, owner *windows.LazyProc
	inJob                     *windows.LazyProc
}

func loadHostThreadAPI() (hostThreadAPI, bool) {
	kernel := windows.NewLazySystemDLL("kernel32.dll")
	api := hostThreadAPI{
		times: kernel.NewProc("GetThreadTimes"), description: kernel.NewProc("GetThreadDescription"),
		owner: kernel.NewProc("GetProcessIdOfThread"), inJob: kernel.NewProc("IsProcessInJob"),
	}
	return api, api.times.Find() == nil && api.description.Find() == nil &&
		api.owner.Find() == nil && api.inJob.Find() == nil
}

func recordHostPerformance(ctx context.Context, j *hostJobAccess, directory string, wakes <-chan hostWake) {
	api, threadsAvailable := loadHostThreadAPI()
	volumes := make(chan chan<- *volumeCounters)
	go sampleHostVolumes(ctx, directory, volumes)
	var recorder hostRecorder
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case wake := <-wakes:
			volume := make(chan *volumeCounters, 1)
			var pending <-chan *volumeCounters
			select {
			case volumes <- volume:
				pending = volume
			default:
				// A slow volume request never queues another request.
			}
			counters := hostCounters{job: readHostJob(j)}
			if threadsAvailable {
				counters.threads = api.jobThreads(ctx, j)
			}
			if pending != nil {
				const volumeWait = 250 * time.Millisecond
				timer := time.NewTimer(volumeWait)
				select {
				case counters.volume = <-pending:
				case <-timer.C:
				case <-ctx.Done():
				}
				timer.Stop()
			}
			recorder.sample(wake, counters)
			if ctx.Err() == nil && recorder.report.valid() {
				_ = writeJSON(directory, hostPerformanceFile, recorder.report)
			}
		}
	}
}

func sampleHostVolumes(ctx context.Context, directory string, requests <-chan chan<- *volumeCounters) {
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case reply := <-requests:
			// A slow device can outlast its sampling interval. The single
			// buffered reply lets the worker close the handle and move on
			// even when the report has already skipped this observation.
			reply <- readHostVolume(directory)
		}
	}
}

func readHostJob(job *hostJobAccess) *jobCounters {
	raw := new(struct {
		User, Kernel, PeriodUser, PeriodKernel int64
		Faults, Processes, Active, Terminated  uint32
		IO                                     windows.IO_COUNTERS
	})
	// #nosec G103 -- JOBOBJECT_BASIC_AND_IO_ACCOUNTING_INFORMATION.
	if !job.query(windows.JobObjectBasicAndIoAccountingInformation, unsafe.Pointer(raw), uint32(unsafe.Sizeof(*raw)), nil) ||
		raw.User < 0 || raw.Kernel < 0 {
		return nil
	}
	return &jobCounters{
		cpu:     cpuTicks{kernel: uint64(raw.Kernel), user: uint64(raw.User)},
		readOps: raw.IO.ReadOperationCount, writeOps: raw.IO.WriteOperationCount,
		readBytes: raw.IO.ReadTransferCount, writeBytes: raw.IO.WriteTransferCount,
	}
}

func (api hostThreadAPI) jobThreads(ctx context.Context, job *hostJobAccess) map[threadKey]threadCPU {
	list := new(struct {
		Assigned, Listed uint32
		PIDs             [256]uintptr
	})
	var returned uint32
	// #nosec G103 -- Fixed-capacity JOBOBJECT_BASIC_PROCESS_ID_LIST.
	if !job.query(windows.JobObjectBasicProcessIdList, unsafe.Pointer(list), uint32(unsafe.Sizeof(*list)), &returned) ||
		list.Assigned != list.Listed || list.Listed > uint32(len(list.PIDs)) ||
		uintptr(returned) < 8+uintptr(list.Listed)*unsafe.Sizeof(uintptr(0)) {
		return nil
	}
	pids := make(map[uint32]struct{}, list.Listed)
	for _, id := range list.PIDs[:list.Listed] {
		if id == 0 || id > math.MaxUint32 || ctx.Err() != nil {
			return nil
		}
		pid := uint32(id)
		p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
		if errors.Is(err, windows.ERROR_INVALID_PARAMETER) {
			continue // Exited between the job listing and OpenProcess.
		}
		if err != nil {
			return nil
		}
		// Keep the verified process object referenced during the thread scan
		// so its PID cannot be reused by an unrelated process meanwhile.
		defer func() { _ = windows.CloseHandle(p) }()
		if job.contains(api.inJob, p) {
			pids[pid] = struct{}{}
		}
	}
	return api.processThreads(ctx, pids)
}

func (api hostThreadAPI) processThreads(ctx context.Context, pids map[uint32]struct{}) map[threadKey]threadCPU {
	if len(pids) == 0 {
		return nil
	}
	h, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return nil
	}
	defer func() { _ = windows.CloseHandle(h) }()
	result := make(map[threadKey]threadCPU)
	const maxSnapshotEntries = 65_536
	size := uint32(unsafe.Sizeof(windows.ThreadEntry32{}))
	entry := windows.ThreadEntry32{Size: size}
	err = windows.Thread32First(h, &entry)
	for scanned, matched := 0, 0; err == nil; scanned++ {
		if scanned == maxSnapshotEntries || ctx.Err() != nil {
			return nil
		}
		if _, ok := pids[entry.OwnerProcessID]; ok {
			matched++
			if matched > maxHostThreads || !api.observeThread(entry, result) {
				return nil
			}
		}
		entry.Size = size // Toolhelp can change the caller's size field.
		err = windows.Thread32Next(h, &entry)
	}
	if !errors.Is(err, windows.ERROR_NO_MORE_FILES) {
		return nil
	}
	return result
}

func (api hostThreadAPI) observeThread(entry windows.ThreadEntry32, result map[threadKey]threadCPU) bool {
	h, err := windows.OpenThread(windows.THREAD_QUERY_LIMITED_INFORMATION, false, entry.ThreadID)
	if err != nil {
		return errors.Is(err, windows.ERROR_INVALID_PARAMETER)
	}
	defer func() { _ = windows.CloseHandle(h) }()
	owner, _, _ := api.owner.Call(uintptr(h))
	if owner != uintptr(entry.OwnerProcessID) {
		return true // The thread may have exited and its ID been reused.
	}
	var created, exited, kernel, user windows.Filetime
	// #nosec G103 -- GetThreadTimes fills four FILETIME outputs.
	ok, _, _ := api.times.Call(uintptr(h), uintptr(unsafe.Pointer(&created)), uintptr(unsafe.Pointer(&exited)),
		uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	if ok == 0 {
		return false
	}
	var name *uint16
	// #nosec G103 -- GetThreadDescription allocates the output with LocalAlloc.
	hr, _, _ := api.description.Call(uintptr(h), uintptr(unsafe.Pointer(&name)))
	if name != nil {
		// #nosec G103 -- Release the native allocation on every return path.
		defer func() { _, _ = windows.LocalFree(windows.Handle(uintptr(unsafe.Pointer(name)))) }()
	}
	if hr&0x80000000 != 0 {
		return false
	}
	ticks := func(t windows.Filetime) uint64 { return uint64(t.HighDateTime)<<32 | uint64(t.LowDateTime) }
	result[threadKey{id: entry.ThreadID, created: ticks(created)}] = threadCPU{
		class: classifyThreadDescription(name), cpu: cpuTicks{kernel: ticks(kernel), user: ticks(user)},
	}
	return true
}

func classifyThreadDescription(name *uint16) threadClass {
	if name == nil {
		return threadOther
	}
	var prefix [len("blockingPool")]byte
	n := 0
	for n < len(prefix) {
		// Only consume the ASCII prefix needed to classify. Stop at the
		// terminator, even if the allocation is shorter than the prefix.
		// #nosec G103 -- Bounded reads of a native NUL-terminated UTF-16 string.
		c := *(*uint16)(unsafe.Add(unsafe.Pointer(name), 2*n))
		if c == 0 || c > 127 {
			break
		}
		prefix[n] = byte(c)
		n++
	}
	return classifyThread(string(prefix[:n]))
}

func readHostVolume(directory string) *volumeCounters {
	dir, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		return nil
	}
	var mount [windows.MAX_LONG_PATH]uint16
	var volume [windows.MAX_PATH]uint16
	if windows.GetVolumePathName(dir, &mount[0], uint32(len(mount))) != nil ||
		windows.GetVolumeNameForVolumeMountPoint(&mount[0], &volume[0], uint32(len(volume))) != nil {
		return nil
	}
	// CreateFile with the trailing slash would open the filesystem root.
	path, err := windows.UTF16PtrFromString(strings.TrimSuffix(windows.UTF16ToString(volume[:]), `\`))
	if err != nil {
		return nil
	}
	h, err := windows.CreateFile(path, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return nil
	}
	defer func() { _ = windows.CloseHandle(h) }()
	return queryDiskPerformance(h)
}

func queryDiskPerformance(volume windows.Handle) *volumeCounters {
	// DISK_PERFORMANCE retains its native size on 32-bit Windows as well.
	var raw struct {
		ReadBytes, WriteBytes, ReadTime, WriteTime, IdleTime int64
		ReadCount, WriteCount, QueueDepth, SplitCount        uint32
		QueryTime                                            int64
		DeviceNumber                                         uint32
		StorageManager                                       [8]uint16
		_                                                    [4]byte
	}
	const ioctlDiskPerformance = 0x00070020
	var returned uint32
	// #nosec G103 -- Fixed DISK_PERFORMANCE output buffer.
	if windows.DeviceIoControl(volume, ioctlDiskPerformance, nil, 0, (*byte)(unsafe.Pointer(&raw)),
		uint32(unsafe.Sizeof(raw)), &returned, nil) != nil || returned != uint32(unsafe.Sizeof(raw)) ||
		raw.ReadBytes < 0 || raw.WriteBytes < 0 || raw.ReadTime < 0 || raw.WriteTime < 0 {
		return nil
	}
	return &volumeCounters{
		readBytes: uint64(raw.ReadBytes), writeBytes: uint64(raw.WriteBytes),
		readTime: uint64(raw.ReadTime), writeTime: uint64(raw.WriteTime),
		readCount: raw.ReadCount, writeCount: raw.WriteCount, queueDepth: raw.QueueDepth,
	}
}
