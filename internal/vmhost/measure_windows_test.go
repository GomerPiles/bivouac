//go:build windows

package vmhost

import (
	"encoding/json"
	"errors"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

type bootMeasurement struct {
	DesktopMS       *int64                `json:"desktop_ready_since_boot_ms"`
	ExplorerStartMS *int64                `json:"console_explorer_start_since_boot_ms"`
	Window          int                   `json:"window_seconds"`
	Samples         []bootSample          `json:"samples"`
	Processes       []backgroundProcess   `json:"top_processes"`
	PSMS            int64                 `json:"powershell_autoload_ms"`
	Workload        *defenderWorkloadTime `json:"defender_workload"`
}

type bootSample struct {
	Second     int     `json:"second"`
	IntervalMS int64   `json:"interval_ms"`
	CPU        float64 `json:"cpu_percent"`
	Read       int64   `json:"disk_read_bytes_per_second"`
	Written    int64   `json:"disk_write_bytes_per_second"`
}

type backgroundProcess struct {
	Name  string `json:"name"`
	CPUMS int64  `json:"cpu_ms"`
}

type defenderWorkloadTime struct {
	CreateMS  int64 `json:"create_ms"`
	ReadMS    int64 `json:"read_ms"`
	DeleteMS  int64 `json:"delete_ms"`
	ExtractMS int64 `json:"extract_ms"`
	CompileMS int64 `json:"compile_ms"`
}

func parseBootMeasurement(b []byte, allowHeadless, workload bool) (*bootMeasurement, error) {
	var m bootMeasurement
	if len(b) > 8192 || json.Unmarshal(b, &m) != nil || m.Window != 15 || len(m.Samples) != m.Window ||
		m.PSMS <= 0 || len(m.Processes) > 6 || (m.DesktopMS == nil && !allowHeadless) || (m.DesktopMS != nil && *m.DesktopMS < 0) ||
		(m.Workload != nil) != workload {
		return nil, errors.New("invalid boot measurement")
	}
	if m.ExplorerStartMS != nil && (m.DesktopMS == nil || *m.ExplorerStartMS < 0 || *m.ExplorerStartMS > *m.DesktopMS) {
		return nil, errors.New("invalid console Explorer start time")
	}
	for i, sample := range m.Samples {
		if sample.Second != i+1 || sample.IntervalMS <= 0 || sample.CPU < 0 || sample.CPU > 100 || sample.Read < 0 || sample.Written < 0 {
			return nil, errors.New("invalid activity sample")
		}
	}
	known := []string{"System", "MsMpEng", "MpDefenderCoreService", "NisSrv", "TiWorker", "TrustedInstaller", "MoUsoCoreWorker",
		"SearchIndexer", "MicrosoftEdgeUpdate", "msedge", "OneDrive", "ngen", "mscorsvw", "svchost", "explorer", "powershell", "other"}
	for _, p := range m.Processes {
		if !slices.Contains(known, p.Name) || p.CPUMS < 0 {
			return nil, errors.New("invalid process sample")
		}
	}
	if w := m.Workload; w != nil && (w.CreateMS < 0 || w.ReadMS < 0 || w.DeleteMS < 0 || w.ExtractMS < 0 || w.CompileMS <= 0) {
		return nil, errors.New("invalid Defender workload measurement")
	}
	return &m, nil
}

func TestBootMeasurementWindowsPowerShell(t *testing.T) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		t.Fatal("system directory unavailable")
	}
	script, err := filepath.Abs("testdata/measure-windows-boot.ps1")
	if err != nil {
		t.Fatal(err)
	}
	ps := filepath.Join(system, "WindowsPowerShell", "v1.0", "powershell.exe")
	cmd := exec.CommandContext(t.Context(), ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script, "-NoDesktopWait")
	// Invoke the inbox modules even when the parent shell is PowerShell 7.
	cmd.Env = append(cmd.Environ(), "PSModulePath="+filepath.Join(filepath.Dir(ps), "Modules"))
	b, err := cmd.Output()
	if err != nil {
		t.Fatal("measurement script failed", err)
	}
	if _, err := parseBootMeasurement(b, true, false); err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(b, &fields) != nil || fields["console_explorer_start_since_boot_ms"] == nil {
		t.Fatal("console Explorer start observation missing")
	}
}
