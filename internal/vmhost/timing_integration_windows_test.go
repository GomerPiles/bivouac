//go:build windows && integration

package vmhost

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/guestagent"
	"golang.org/x/sys/windows"
)

var timingRuns = flag.Int("lab.timing-runs", 0, "number of cold no-NIC timing clones (1-20)")
var timingWorkload = flag.Bool("lab.timing-defender-workload", false, "run the fixed Defender workload after boot sampling")

//go:embed testdata/measure-windows-boot.ps1
var measureBootScript string

type timingRun struct {
	Run           int              `json:"run"`
	CPU           uint32           `json:"cpu"`
	MemoryMB      uint64           `json:"memory_mb"`
	CreateAgentMS *int64           `json:"create_to_agent_ms"`
	Measurement   *bootMeasurement `json:"measurement"`
	InitialBytes  *int64           `json:"initial_disk_bytes"`
	FinalBytes    *int64           `json:"final_disk_bytes"`
	GrowthBytes   *int64           `json:"disk_growth_bytes"`
	Failure       string           `json:"failure,omitempty"`
	Cleaned       bool             `json:"cleaned"`
}

// Capture the size of the owned differencing disk before HCS starts it.
type timingDisk struct {
	native
	initialBytes *int64
}

func (d *timingDisk) CreateDisk(child, parent string) error {
	if err := d.native.CreateDisk(child, parent); err != nil {
		return err
	}
	info, err := os.Stat(child)
	if err == nil {
		size := info.Size()
		d.initialBytes = &size
	}
	return nil
}

func TestLabTiming(t *testing.T) {
	if *timingRuns == 0 {
		t.Skip("timing flags not provided")
	}
	if *timingRuns < 1 || *timingRuns > 20 || !windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("timing lab requires 1-20 runs and explicit elevation")
	}
	if b, err := hex.DecodeString(*lab.imageSHA256); err != nil || len(b) != 32 {
		t.Fatal("timing image needs a SHA-256 pin")
	}
	if err := protectedEmptyDirectory(*lab.root); err != nil {
		t.Fatal("timing lab root must be a new or empty protected directory")
	}
	pin, err := pinImage(*lab.image, *lab.imageSHA256)
	if err != nil {
		t.Fatal("timing image pin failed")
	}
	defer func() { _ = windows.CloseHandle(pin) }()
	f, err := os.OpenFile(*lab.results, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		t.Fatal("timing results file must be new")
	}
	defer func() { _ = f.Close() }()
	out := &results{f: f}
	host, err := Open(*lab.root, "lab-timing")
	if err != nil {
		t.Fatal("open timing VM host failed")
	}
	defer func() { _ = host.Close() }()
	host.gpuInterface = os.Getenv("BIVOUAC_LAB_GPU_INTERFACE")
	for i := 1; i <= *timingRuns; i++ {
		r := timingRun{Run: i, CPU: 4, MemoryMB: 8192}
		if err := waitForReserves(t, r.MemoryMB, out); err != nil {
			r.Failure, r.Cleaned = "reserves", true
		} else {
			r = measureColdClone(t.Context(), host, r)
		}
		out.write(t, r)
		if r.Failure != "" {
			t.Errorf("timing run %d failed at %s", i, r.Failure)
		}
		if !r.Cleaned || r.Failure == "reserves" {
			break
		}
	}
}

func measureColdClone(parent context.Context, host *Host, r timingRun) (result timingRun) {
	result = r
	ctx, cancel := context.WithTimeout(parent, 4*time.Minute)
	defer cancel()
	stopWatching := watchReserves(ctx, cancel)
	defer stopWatching()
	var id [5]byte
	if _, err := rand.Read(id[:]); err != nil {
		result.Failure, result.Cleaned = "guest_name", true
		return result
	}
	name := "bivouac-lab-" + hex.EncodeToString(id[:])
	disk := &timingDisk{native: host.native}
	host.native = disk
	start := time.Now()
	guest, err := host.Create(ctx, Spec{Name: name, Image: *lab.image, CPU: r.CPU, MemoryMB: r.MemoryMB, GPU: true, Services: []Service{{ID: guestagent.ServiceID}}})
	host.native = disk.native
	result.InitialBytes = disk.initialBytes
	if err != nil {
		result.Failure = "create"
		result.Cleaned = !errors.Is(err, errRetained)
		return result
	}
	defer func() {
		info, err := host.root.Stat(filepath.Join(guest.Name, diskFile))
		if err == nil {
			size := info.Size()
			result.FinalBytes = &size
			if result.InitialBytes != nil {
				growth := size - *result.InitialBytes
				result.GrowthBytes = &growth
			}
		}
		if result.GrowthBytes == nil && result.Failure == "" {
			result.Failure = "disk_measurement"
		}
		clean, cancelClean := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancelClean()
		result.Cleaned = host.Destroy(clean, guest) == nil
		if !result.Cleaned && result.Failure == "" {
			result.Failure = "destroy"
		}
	}()
	dial := guestagent.DialHvsock(guest.RuntimeID)
	if proveLabAgent(ctx, dial) != nil {
		result.Failure = "agent_proof"
		return result
	}
	ms := time.Since(start).Milliseconds()
	result.CreateAgentMS = &ms
	result.Measurement, result.Failure = measureLabBoot(ctx, dial)
	return result
}

func measureLabBoot(ctx context.Context, dial guestagent.Dialer) (*bootMeasurement, string) {
	command := `& ([ScriptBlock]::Create([Console]::In.ReadToEnd()));exit $LASTEXITCODE`
	if *timingWorkload {
		command = `& ([ScriptBlock]::Create([Console]::In.ReadToEnd())) -DefenderWorkload;exit $LASTEXITCODE`
	}
	out := &validationOutput{}
	argv := []string{"powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", encodedPowerShell(command)}
	if err := guestagent.Run(ctx, dial, argv, strings.NewReader(measureBootScript), out); err != nil {
		return nil, "guest_measurement"
	}
	report, err := parseBootMeasurement(out.pending, false, *timingWorkload)
	if err != nil {
		return nil, "measurement_shape"
	}
	return report, ""
}
