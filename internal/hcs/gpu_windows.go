//go:build windows

package hcs

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/command"
	"github.com/GomerPiles/bivouac/internal/dxgi"
	"golang.org/x/sys/windows"
)

// Hyper-V owns eligibility. Keep interface names opaque, including their
// driver-specific suffixes. Base64 avoids the host console's code page.
const partitionableGPUs = `$ErrorActionPreference = 'Stop'
$PSModuleAutoLoadingPreference = 'None'
$query = [System.Management.ManagementObjectSearcher]::new('root\virtualization\v2', 'SELECT Name FROM Msvm_PartitionableGpu')
$query.Options.Timeout = [TimeSpan]::FromSeconds(5)
$count = 0
foreach ($gpu in $query.Get()) {
    if (++$count -gt 32) { exit 1 }
    $name = $gpu['Name']
    if ([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 1024 -or $name -match '\p{Cc}') { exit 1 }
    [Console]::WriteLine([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($name)))
}`

// GPUAssignment resolves an administrator's optional selection against the
// current local inventory. Only the inventory supplies paths to HCS.
func GPUAssignment(ctx context.Context, pin string) (ModifyRequest, error) {
	if err := ctx.Err(); err != nil {
		return ModifyRequest{}, err
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return ModifyRequest{}, errors.New("cannot locate Windows system directory")
	}
	ps := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	query, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := (command.Native{}).OutputLimit(query, ps, []string{"-NoProfile", "-NonInteractive", "-Command", partitionableGPUs}, 128<<10)
	if ctx.Err() != nil {
		return ModifyRequest{}, ctx.Err()
	}
	if query.Err() != nil {
		return ModifyRequest{}, errors.New("Hyper-V GPU inventory timed out")
	}
	if err != nil {
		return ModifyRequest{}, errors.New("Hyper-V GPU inventory unavailable. Check vmms and Hyper-V WMI permissions")
	}
	return selectGPU(out, pin, dxgi.Preferred)
}

func selectGPU(out []byte, pin string, prefer func([]string) int) (ModifyRequest, error) {
	var names []string
	for row := range strings.Lines(string(out)) {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimSuffix(row, "\n"), "\r"))
		name := string(decoded)
		if err != nil || len(names) >= 32 || name == "" || ValidateGPUInterface(name) != nil {
			return ModifyRequest{}, errors.New("invalid Hyper-V GPU inventory")
		}
		if slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(n, name) }) {
			return ModifyRequest{}, errors.New("duplicate interface in Hyper-V GPU inventory")
		}
		names = append(names, name)
	}
	if len(names) == 0 {
		return ModifyRequest{}, errors.New("no partitionable GPU. Check the host display driver and Hyper-V GPU inventory")
	}
	if pin != "" {
		for _, name := range names {
			if strings.EqualFold(pin, name) {
				return gpuRequest(name), nil
			}
		}
		return ModifyRequest{}, errors.New("gpu_interface is unavailable. Check the Hyper-V GPU inventory")
	}
	if len(names) == 1 {
		return gpuRequest(names[0]), nil
	}
	slices.Sort(names)
	return gpuRequest(names[prefer(names)]), nil
}
