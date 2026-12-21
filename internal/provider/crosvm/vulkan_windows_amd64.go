//go:build windows && amd64

package crosvm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	vkStructureTypeApplicationInfo    = 0
	vkStructureTypeInstanceCreateInfo = 1
	vkAPIVersion10                    = 1 << 22
	vkPhysicalDeviceTypeCPU           = 4

	vulkanDeviceLimit = 64
	vulkanOutputLimit = 1024
	vulkanTimeout     = 20 * time.Second
)

type vkInstance uintptr
type vkPhysicalDevice uintptr

type vkApplicationInfo struct {
	sType              uint32
	pNext              unsafe.Pointer
	pApplicationName   *byte
	applicationVersion uint32
	pEngineName        *byte
	engineVersion      uint32
	apiVersion         uint32
}

type vkInstanceCreateInfo struct {
	sType                   uint32
	pNext                   unsafe.Pointer
	flags                   uint32
	pApplicationInfo        *vkApplicationInfo
	enabledLayerCount       uint32
	ppEnabledLayerNames     **byte
	enabledExtensionCount   uint32
	ppEnabledExtensionNames **byte
}

// VkPhysicalDeviceProperties has size 824 and alignment 8 in the Win64 ABI.
// The unused bytes include the driver strings, which never leave the child.
type vkPhysicalDeviceProperties struct {
	_          [0]uint64
	_          [4]uint32
	deviceType uint32
	_          [804]byte
}

type vulkanResult struct {
	Stage               string   `json:"stage"`
	VkResult            int32    `json:"vk_result"`
	DeviceCount         uint32   `json:"device_count"`
	HardwareDeviceCount uint32   `json:"hardware_device_count"`
	DeviceTypes         []uint32 `json:"device_types"`
}

func (r vulkanResult) healthy() bool {
	return r.Stage == "enumerated" && r.HardwareDeviceCount > 0
}

func (r vulkanResult) unavailable() error {
	return fmt.Errorf("host Vulkan is unavailable (stage=%s vk_result=%d device_count=%d hardware_device_count=%d device_types=%v)",
		r.Stage, r.VkResult, r.DeviceCount, r.HardwareDeviceCount, r.DeviceTypes)
}

func parseVulkanResult(out []byte) (vulkanResult, bool) {
	var r vulkanResult
	if len(out) > vulkanOutputLimit || json.Unmarshal(out, &r) != nil {
		return vulkanResult{}, false
	}
	// Both ends are the same executable. The encoder's record rules out
	// omitted, duplicate, and unknown fields even when Unmarshal accepts them.
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(canonical, bytes.TrimSpace(out)) || r.DeviceTypes == nil {
		return vulkanResult{}, false
	}
	var hardware uint32
	for _, deviceType := range r.DeviceTypes {
		if deviceType != vkPhysicalDeviceTypeCPU {
			hardware++
		}
	}
	if hardware != r.HardwareDeviceCount {
		return vulkanResult{}, false
	}
	var valid bool
	switch r.Stage {
	case "enumerated":
		valid = r.VkResult == 0 && r.DeviceCount <= vulkanDeviceLimit && int(r.DeviceCount) == len(r.DeviceTypes)
	case "loader", "instance_handle":
		valid = r.VkResult == 0 && r.DeviceCount == 0 && len(r.DeviceTypes) == 0
	case "vkCreateInstance":
		valid = r.VkResult != 0 && r.DeviceCount == 0 && len(r.DeviceTypes) == 0
	case "vkEnumeratePhysicalDevices":
		valid = r.VkResult != 0 && r.DeviceCount <= vulkanDeviceLimit && len(r.DeviceTypes) == 0
	case "device_limit":
		valid = r.VkResult == 0 && r.DeviceCount > vulkanDeviceLimit && len(r.DeviceTypes) == 0
	case "device_handle":
		valid = r.VkResult == 0 && r.DeviceCount > 0 && r.DeviceCount <= vulkanDeviceLimit && len(r.DeviceTypes) == 0
	}
	return r, valid
}

type vulkanOutput struct {
	data [vulkanOutputLimit + 1]byte
	size int
}

func (o *vulkanOutput) Write(p []byte) (int, error) {
	o.size += copy(o.data[o.size:], p)
	return len(p), nil
}

func checkHostVulkan(ctx context.Context) error {
	self, err := os.Executable()
	if err != nil {
		return (vulkanResult{Stage: "child_start"}).unavailable()
	}
	ctx, cancel := context.WithTimeout(ctx, vulkanTimeout)
	defer cancel()
	// #nosec G702 -- The current executable receives fixed internal arguments.
	cmd := exec.CommandContext(ctx, self, "crosvm", "probe-host-vulkan")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.WaitDelay = time.Second // Bound stdout draining if another process inherits the pipe.
	var out vulkanOutput
	cmd.Stdout = &out
	err = cmd.Run()
	switch ctx.Err() {
	case context.DeadlineExceeded:
		return (vulkanResult{Stage: "child_timeout"}).unavailable()
	case context.Canceled:
		return (vulkanResult{Stage: "child_canceled"}).unavailable()
	}
	result, valid := parseVulkanResult(out.data[:out.size])
	if err != nil {
		var exit *exec.ExitError
		if valid && !result.healthy() && errors.As(err, &exit) && exit.ExitCode() == 1 {
			return result.unavailable()
		}
		return (vulkanResult{Stage: "child_exit"}).unavailable()
	}
	if !valid {
		return (vulkanResult{Stage: "child_output"}).unavailable()
	}
	if !result.healthy() {
		return result.unavailable()
	}
	return nil
}

// RunVulkanProbe is the internal child command. Vendor ICDs can hang or crash
// in the loader, so the controller never calls the Vulkan API itself.
func RunVulkanProbe(out io.Writer) error {
	result := probeVulkan()
	if err := json.NewEncoder(out).Encode(result); err != nil {
		return (vulkanResult{Stage: "child_output"}).unavailable()
	}
	if !result.healthy() {
		return result.unavailable()
	}
	return nil
}

func probeVulkan() vulkanResult {
	r := vulkanResult{Stage: "loader", DeviceTypes: []uint32{}}
	dll := windows.NewLazySystemDLL("vulkan-1.dll")
	create := dll.NewProc("vkCreateInstance")
	destroy := dll.NewProc("vkDestroyInstance")
	enumerate := dll.NewProc("vkEnumeratePhysicalDevices")
	properties := dll.NewProc("vkGetPhysicalDeviceProperties")
	for _, proc := range []*windows.LazyProc{create, destroy, enumerate, properties} {
		if proc.Find() != nil {
			return r
		}
	}

	app := vkApplicationInfo{sType: vkStructureTypeApplicationInfo, apiVersion: vkAPIVersion10}
	info := vkInstanceCreateInfo{sType: vkStructureTypeInstanceCreateInfo, pApplicationInfo: &app}
	var instance vkInstance
	// #nosec G103 -- VkInstanceCreateInfo and VkInstance use the Win64 ABI.
	code, _, _ := syscall.SyscallN(create.Addr(), uintptr(unsafe.Pointer(&info)), 0, uintptr(unsafe.Pointer(&instance)))
	if r.VkResult = asVkResult(code); r.VkResult != 0 {
		r.Stage = "vkCreateInstance"
		return r
	}
	if instance == 0 {
		r.Stage = "instance_handle"
		return r
	}
	defer func() { _, _, _ = syscall.SyscallN(destroy.Addr(), uintptr(instance), 0) }()

	var count uint32
	// #nosec G103 -- A null device array queries the count through uint32_t*.
	code, _, _ = syscall.SyscallN(enumerate.Addr(), uintptr(instance), uintptr(unsafe.Pointer(&count)), 0)
	if r.VkResult = asVkResult(code); r.VkResult != 0 {
		r.Stage = "vkEnumeratePhysicalDevices"
		return r
	}
	r.DeviceCount = count
	if count > vulkanDeviceLimit {
		r.Stage = "device_limit"
		return r
	}
	r.Stage = "enumerated"
	if count == 0 {
		return r
	}
	devices := make([]vkPhysicalDevice, count)
	// #nosec G103 -- The device array has room for the supplied count of handles.
	code, _, _ = syscall.SyscallN(enumerate.Addr(), uintptr(instance), uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&devices[0])))
	if r.VkResult = asVkResult(code); r.VkResult != 0 {
		r.Stage = "vkEnumeratePhysicalDevices"
		return r
	}
	if count > r.DeviceCount {
		r.Stage = "device_handle"
		return r
	}
	r.DeviceCount = count
	for _, device := range devices[:count] {
		if device == 0 {
			r.Stage = "device_handle"
			return r
		}
	}
	for _, device := range devices[:count] {
		var props vkPhysicalDeviceProperties
		// #nosec G103 -- The aligned output buffer holds the complete Win64 properties structure.
		_, _, _ = syscall.SyscallN(properties.Addr(), uintptr(device), uintptr(unsafe.Pointer(&props)))
		r.DeviceTypes = append(r.DeviceTypes, props.deviceType)
		if props.deviceType != vkPhysicalDeviceTypeCPU {
			r.HardwareDeviceCount++
		}
	}
	return r
}

func asVkResult(code uintptr) int32 {
	// #nosec G115 -- VkResult is signed and occupies the low 32 return bits.
	return int32(code)
}
