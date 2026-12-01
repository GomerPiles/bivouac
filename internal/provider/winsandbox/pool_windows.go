package winsandbox

import (
	"errors"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ReadPool needs no privilege. It loads kernel32 by absolute path per call
// and releases it, like the perf sampler.
func ReadPool() (Pool, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return Pool{}, errors.New("system directory unavailable")
	}
	kernel, err := windows.LoadDLL(filepath.Join(system, "kernel32.dll"))
	if err != nil {
		return Pool{}, errors.New("kernel32 unavailable")
	}
	defer func() { _ = kernel.Release() }()
	api, err := kernel.FindProc("K32GetPerformanceInfo")
	if err != nil {
		return Pool{}, errors.New("K32GetPerformanceInfo unavailable")
	}
	// PERFORMANCE_INFORMATION: SIZE_T fields count pages.
	var info struct {
		Size                                               uint32
		CommitTotal, CommitLimit, CommitPeak               uintptr
		PhysicalTotal, PhysicalAvailable, SystemCache      uintptr
		KernelTotal, KernelPaged, KernelNonpaged, PageSize uintptr
		HandleCount, ProcessCount, ThreadCount             uint32
	}
	info.Size = uint32(unsafe.Sizeof(info))
	// #nosec G103 -- Fixed documented PERFORMANCE_INFORMATION buffer remains live during this synchronous read-only query.
	if ok, _, _ := api.Call(uintptr(unsafe.Pointer(&info)), uintptr(info.Size)); ok == 0 {
		return Pool{}, errors.New("performance information unavailable")
	}
	page, kernelPages, physicalPages := uint64(info.PageSize), uint64(info.KernelPaged)+uint64(info.KernelNonpaged), uint64(info.PhysicalTotal)
	if page == 0 || physicalPages == 0 || kernelPages > ^uint64(0)/page || physicalPages > ^uint64(0)/page {
		return Pool{}, errors.New("invalid performance information")
	}
	return Pool{KernelBytes: kernelPages * page, PhysicalBytes: physicalPages * page}, nil
}
