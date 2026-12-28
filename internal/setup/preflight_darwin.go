//go:build darwin

package setup

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/dnsproxy"
	"github.com/GomerPiles/bivouac/internal/provider/vz"
	"github.com/GomerPiles/bivouac/internal/vm"
	"golang.org/x/sys/unix"
)

// StoredBaseline summarizes a baseline already present in bivouac's VM store.
type StoredBaseline struct {
	Name      string
	OS        string
	RunnerDir string
	Sudo      bool
	Prepared  bool
}

// TartVM summarizes a local Tart VM discovered under ~/.tart/vms.
type TartVM struct {
	Name string
	Path string
	OS   string
}

// MacOSReport holds read-only preflight results and local VM discovery.
type MacOSReport struct {
	Checks          []Check
	FreeBytes       uint64
	TarteletRunning bool
	StoredBaselines []StoredBaseline
	TartVMs         []TartVM
}

func Preflight() []Check {
	if runtime.GOARCH != "arm64" {
		return []Check{{Name: "Architecture", Detail: "Apple Silicon (arm64) required for Virtualization.framework macOS setup", Blocked: true, manual: true}}
	}
	return []Check{{Name: "Architecture", Detail: "Apple Silicon (arm64)"}}
}

// PreflightMacOS inspects the Apple Silicon host read-only without launching
// any VM or modifying files.
func PreflightMacOS(ctx context.Context, vmsDir, exe string) MacOSReport {
	var r MacOSReport
	if runtime.GOARCH != "arm64" {
		r.Checks = append(r.Checks, Check{Name: "Architecture", Detail: "Apple Silicon (arm64) required", Blocked: true, manual: true})
		return r
	}
	r.Checks = append(r.Checks, Check{Name: "Architecture", Detail: "Apple Silicon (arm64)"})

	if exe == "" {
		exe, _ = os.Executable()
	}
	if err := vm.CheckEntitlement(ctx, exe); err != nil {
		r.Checks = append(r.Checks, Check{
			Name:    "Virtualization entitlement",
			Detail:  "binary lacks com.apple.security.virtualization; sign with tools/macos/bivouac.entitlements or use the packaged macOS build",
			Blocked: true,
			manual:  true,
		})
	} else {
		r.Checks = append(r.Checks, Check{Name: "Virtualization entitlement", Detail: "signed with com.apple.security.virtualization"})
	}

	if err := vm.Store(vmsDir).CheckSocketPath(); err != nil {
		r.Checks = append(r.Checks, Check{Name: "VM store path", Detail: err.Error(), Blocked: true, manual: true})
	} else {
		r.Checks = append(r.Checks, Check{Name: "VM store path", Detail: "socket path fits macOS 103-byte limit"})
	}

	if err := vz.CheckIsolation(ctx); err != nil {
		r.Checks = append(r.Checks, Check{Name: "Rootless network", Detail: err.Error(), Blocked: true, manual: true})
	} else {
		r.Checks = append(r.Checks, Check{Name: "Rootless network", Detail: "sandboxed guest network policy available"})
	}

	if servers, err := dnsproxy.Servers(nil); err != nil || len(servers) == 0 {
		r.Checks = append(r.Checks, Check{Name: "Host DNS", Detail: "no primary DNS resolver detected; configure network.dns_servers or check network", Blocked: true, manual: true})
	} else {
		r.Checks = append(r.Checks, Check{Name: "Host DNS", Detail: fmt.Sprintf("%d primary resolver(s) detected", len(servers))})
	}

	if free, err := freeDiskBytes(vmsDir); err == nil {
		r.FreeBytes = free
		r.Checks = append(r.Checks, Check{Name: "Disk space", Detail: fmt.Sprintf("%d GiB free on VM store volume", free>>30)})
	}

	if ps, err := exec.CommandContext(ctx, "/bin/ps", "-axo", "command").Output(); err == nil && strings.Contains(string(ps), "Tartelet.app") {
		r.TarteletRunning = true
		r.Checks = append(r.Checks, Check{Name: "Tartelet", Detail: "running; reserving foreign_slots=1 for Apple's 2-VM macOS limit"})
	}

	r.StoredBaselines = discoverStoredBaselines(vmsDir)
	if home, err := os.UserHomeDir(); err == nil {
		r.TartVMs = discoverTartVMs(filepath.Join(home, ".tart", "vms"))
	}
	return r
}

func freeDiskBytes(dir string) (uint64, error) {
	probe := dir
	for {
		if _, err := os.Stat(probe); err == nil {
			break
		}
		parent := filepath.Dir(probe)
		if parent == probe {
			break
		}
		probe = parent
	}
	var st unix.Statfs_t
	if err := unix.Statfs(probe, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

func discoverStoredBaselines(vmsDir string) []StoredBaseline {
	entries, err := os.ReadDir(vmsDir)
	if err != nil {
		return nil
	}
	var out []StoredBaseline
	for _, e := range entries {
		name := e.Name()
		if !e.IsDir() || strings.HasPrefix(name, ".") || strings.HasPrefix(name, config.NamePrefix) {
			continue
		}
		m, err := vm.ReadManifest(filepath.Join(vmsDir, name))
		if err != nil {
			continue
		}
		out = append(out, StoredBaseline{
			Name:      name,
			OS:        m.OS,
			RunnerDir: m.Guest.RunnerDir,
			Sudo:      m.Guest.Sudo,
			Prepared:  m.Prepared != nil || m.Build != nil,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func discoverTartVMs(tartDir string) []TartVM {
	entries, err := os.ReadDir(tartDir)
	if err != nil {
		return nil
	}
	var out []TartVM
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		dir := filepath.Join(tartDir, e.Name())
		data, err := os.ReadFile(filepath.Join(dir, "config.json"))
		if err != nil {
			continue
		}
		var cfg struct {
			OS string `json:"os"`
		}
		if json.Unmarshal(data, &cfg) != nil || cfg.OS == "" {
			continue
		}
		if _, err := os.Stat(filepath.Join(dir, "disk.img")); err != nil {
			continue
		}
		out = append(out, TartVM{Name: e.Name(), Path: dir, OS: strings.ToLower(cfg.OS)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
