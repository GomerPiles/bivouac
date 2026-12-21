//go:build windows && amd64

package crosvm

import (
	"bytes"
	"testing"
	"unsafe"
)

func TestVulkanWin64ABI(t *testing.T) {
	var app vkApplicationInfo
	var info vkInstanceCreateInfo
	var props vkPhysicalDeviceProperties
	// Vulkan-Headers vulkan_core.h, Win64 pointer and uint64_t alignment.
	for _, tc := range []struct {
		name string
		got  uintptr
		want uintptr
	}{
		{"VkApplicationInfo size", unsafe.Sizeof(app), 48},
		{"VkApplicationInfo alignment", unsafe.Alignof(app), 8},
		{"app sType", unsafe.Offsetof(app.sType), 0},
		{"app pNext", unsafe.Offsetof(app.pNext), 8},
		{"pApplicationName", unsafe.Offsetof(app.pApplicationName), 16},
		{"applicationVersion", unsafe.Offsetof(app.applicationVersion), 24},
		{"pEngineName", unsafe.Offsetof(app.pEngineName), 32},
		{"engineVersion", unsafe.Offsetof(app.engineVersion), 40},
		{"apiVersion", unsafe.Offsetof(app.apiVersion), 44},
		{"VkInstanceCreateInfo size", unsafe.Sizeof(info), 64},
		{"VkInstanceCreateInfo alignment", unsafe.Alignof(info), 8},
		{"create sType", unsafe.Offsetof(info.sType), 0},
		{"create pNext", unsafe.Offsetof(info.pNext), 8},
		{"flags", unsafe.Offsetof(info.flags), 16},
		{"pApplicationInfo", unsafe.Offsetof(info.pApplicationInfo), 24},
		{"enabledLayerCount", unsafe.Offsetof(info.enabledLayerCount), 32},
		{"ppEnabledLayerNames", unsafe.Offsetof(info.ppEnabledLayerNames), 40},
		{"enabledExtensionCount", unsafe.Offsetof(info.enabledExtensionCount), 48},
		{"ppEnabledExtensionNames", unsafe.Offsetof(info.ppEnabledExtensionNames), 56},
		{"VkPhysicalDeviceProperties size", unsafe.Sizeof(props), 824},
		{"VkPhysicalDeviceProperties alignment", unsafe.Alignof(props), 8},
		{"deviceType", unsafe.Offsetof(props.deviceType), 16},
		{"VkInstance size", unsafe.Sizeof(vkInstance(0)), 8},
		{"VkPhysicalDevice size", unsafe.Sizeof(vkPhysicalDevice(0)), 8},
		{"VK_STRUCTURE_TYPE_APPLICATION_INFO", vkStructureTypeApplicationInfo, 0},
		{"VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO", vkStructureTypeInstanceCreateInfo, 1},
		{"VK_API_VERSION_1_0", vkAPIVersion10, 0x00400000},
		{"VK_PHYSICAL_DEVICE_TYPE_CPU", vkPhysicalDeviceTypeCPU, 4},
	} {
		if tc.got != tc.want {
			t.Errorf("%s = %d, want %d", tc.name, tc.got, tc.want)
		}
	}
	if got := asVkResult(0xfffffff3); got != -13 {
		t.Errorf("signed VkResult = %d, want -13", got)
	}
}

func TestParseVulkanResult(t *testing.T) {
	for _, tc := range []struct {
		name    string
		out     string
		valid   bool
		healthy bool
	}{
		{"mixed", `{"stage":"enumerated","vk_result":0,"device_count":2,"hardware_device_count":1,"device_types":[4,2]}`, true, true},
		{"CPU only", `{"stage":"enumerated","vk_result":0,"device_count":1,"hardware_device_count":0,"device_types":[4]}`, true, false},
		{"no devices", `{"stage":"enumerated","vk_result":0,"device_count":0,"hardware_device_count":0,"device_types":[]}`, true, false},
		{"instance failure", `{"stage":"vkCreateInstance","vk_result":-13,"device_count":0,"hardware_device_count":0,"device_types":[]}`, true, false},
		{"incomplete enumeration", `{"stage":"vkEnumeratePhysicalDevices","vk_result":5,"device_count":2,"hardware_device_count":0,"device_types":[]}`, true, false},
		{"device limit", `{"stage":"device_limit","vk_result":0,"device_count":65,"hardware_device_count":0,"device_types":[]}`, true, false},
		{"unknown field", `{"stage":"enumerated","vk_result":0,"device_count":1,"hardware_device_count":1,"device_types":[1],"extra":1}`, false, false},
		{"duplicate field", `{"stage":"enumerated","stage":"enumerated","vk_result":0,"device_count":1,"hardware_device_count":1,"device_types":[1]}`, false, false},
		{"missing field", `{"stage":"enumerated","device_count":1,"hardware_device_count":1,"device_types":[1]}`, false, false},
		{"extra value", `{"stage":"enumerated","vk_result":0,"device_count":1,"hardware_device_count":1,"device_types":[1]}{}`, false, false},
		{"hardware count mismatch", `{"stage":"enumerated","vk_result":0,"device_count":1,"hardware_device_count":1,"device_types":[4]}`, false, false},
		{"device count mismatch", `{"stage":"enumerated","vk_result":0,"device_count":2,"hardware_device_count":1,"device_types":[1]}`, false, false},
		{"null array", `{"stage":"enumerated","vk_result":0,"device_count":0,"hardware_device_count":0,"device_types":null}`, false, false},
		{"unknown stage", `{"stage":"unknown","vk_result":0,"device_count":0,"hardware_device_count":0,"device_types":[]}`, false, false},
		{"malformed", `{"stage"`, false, false},
		{"empty", "", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, valid := parseVulkanResult([]byte(tc.out + "\n"))
			if valid != tc.valid || (valid && result.healthy()) != tc.healthy {
				t.Fatalf("result = %+v, valid = %v", result, valid)
			}
		})
	}
}

func TestVulkanOutputBound(t *testing.T) {
	var out vulkanOutput
	good := []byte(`{"stage":"enumerated","vk_result":0,"device_count":1,"hardware_device_count":1,"device_types":[1]}`)
	_, _ = out.Write(good)
	_, _ = out.Write(bytes.Repeat([]byte{' '}, 2*vulkanOutputLimit))
	if out.size != vulkanOutputLimit+1 {
		t.Fatalf("retained %d bytes", out.size)
	}
	if _, valid := parseVulkanResult(out.data[:out.size]); valid {
		t.Fatal("oversized output accepted")
	}
}
