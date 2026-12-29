//go:build windows

package hcs

import (
	"context"
	"encoding/base64"
	"errors"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/GomerPiles/bivouac/internal/command"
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
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return ModifyRequest{}, errors.New("cannot locate Windows system directory")
	}
	ps := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := (command.Native{}).OutputLimit(ctx, ps, []string{"-NoProfile", "-NonInteractive", "-Command", partitionableGPUs}, 128<<10)
	if err != nil {
		return ModifyRequest{}, errors.New("Hyper-V GPU inventory unavailable; check Get-VMHostPartitionableGpu as administrator")
	}
	return selectGPU(out, pin)
}

func selectGPU(out []byte, pin string) (ModifyRequest, error) {
	var choice string
	count := 0
	for row := range strings.Lines(string(out)) {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSuffix(strings.TrimSuffix(row, "\n"), "\r"))
		name := string(decoded)
		count++
		if err != nil || count > 32 || len(name) > 4096 || strings.TrimSpace(name) == "" || !utf8.ValidString(name) || strings.ContainsAny(name, "\x00\r\n") {
			return ModifyRequest{}, errors.New("invalid Hyper-V GPU inventory")
		}
		if pin == "" || strings.EqualFold(pin, name) {
			if choice != "" {
				return ModifyRequest{}, errors.New("multiple partitionable GPUs; set gpu_interface to a unique Get-VMHostPartitionableGpu Name")
			}
			choice = name
		}
	}
	if count == 0 {
		return ModifyRequest{}, errors.New("no partitionable GPU; check Get-VMHostPartitionableGpu as administrator")
	}
	if choice == "" {
		return ModifyRequest{}, errors.New("gpu_interface is unavailable; check Get-VMHostPartitionableGpu Name")
	}
	return gpuRequest(choice), nil
}
