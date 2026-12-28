package main

import (
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/provider/winsandbox"
	"github.com/GomerPiles/bivouac/internal/state"
	"github.com/GomerPiles/bivouac/internal/wsb"
)

type versionOnly struct{ winsandbox.Client }

func (versionOnly) Version(context.Context) (wsb.Version, error) {
	return wsb.Version{0, 8, 114, 0}, nil
}

func TestDoctorWinSandbox(t *testing.T) {
	host := hostinfo.Info{CPUs: 8, MemoryBytes: 32 << 30}
	found := func() (winsandbox.Client, error) { return versionOnly{}, nil }
	missing := func() (winsandbox.Client, error) { return nil, wsb.ErrUnavailable }
	pool := func(percent uint64) func() (winsandbox.Pool, error) {
		return func() (winsandbox.Pool, error) {
			return winsandbox.Pool{KernelBytes: percent << 20, PhysicalBytes: 100 << 20}, nil
		}
	}
	for _, tc := range []struct {
		name    string
		resolve func() (winsandbox.Client, error)
		percent uint64
		want    map[string]string // check name prefix -> level
		detail  string
	}{
		{"healthy", found, 10, map[string]string{"winsandbox": "PASS", "kernel pool": "PASS"}, "10.0% of physical memory"},
		{"warn", found, 30, map[string]string{"winsandbox": "PASS", "kernel pool": "WARN"}, "warning threshold"},
		{"over limit", found, 60, map[string]string{"winsandbox": "PASS", "kernel pool": "FAIL"}, "above the 50% limit"},
		{"no wsb", missing, 10, map[string]string{"winsandbox": "FAIL", "kernel pool": "PASS"}, "wsb is not available"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := map[string]string{}
			var details strings.Builder
			doctorWinSandbox(context.Background(), "fixture", config.WinSandbox{MemoryGB: 8}, host, config.Budget{}, tc.resolve, pool(tc.percent), func(level, name, detail string) {
				got[strings.TrimSuffix(name, " fixture")] = level
				details.WriteString(detail + "\n")
			})
			for check, level := range tc.want {
				if got[check] != level {
					t.Errorf("%s = %s, want %s", check, got[check], level)
				}
			}
			if got["Windows Sandbox"] != "WARN" || !strings.Contains(details.String(), "trusted jobs") || got["Sandbox runner"] != "FAIL" || got["budget"] != "" || !strings.Contains(details.String(), tc.detail) {
				t.Fatal(got, details.String())
			}
			if got["winsandbox"] == "PASS" && !strings.Contains(details.String(), "wsb 0.8.114.0") {
				t.Fatal("version not printed", details.String())
			}
		})
	}
}

func TestDaemonBuildsTrustedWinSandbox(t *testing.T) {
	cfg, err := config.Parse([]byte(`
[github]
url = "https://github.com/example-org"
app_client_id = "12345"
app_installation_id = 67890
private_key_secret = "app-key"
demand = "jit"
[providers.sandbox]
type = "winsandbox"
labels = ["self-hosted", "Windows", "bivouac-windows-sandbox"]
idle_pool = 1
[providers.sandbox.winsandbox]
experimental = true
trusted = true
runner_archive = 'D:\Runner\runner.zip'
runner_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
memory_gb = 4
`))
	if err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(t.TempDir(), newID)
	if err != nil {
		t.Fatal(err)
	}
	providers, err := buildProviders(context.Background(), cfg, store, t.TempDir(), nil)
	if runtime.GOOS != "windows" {
		if providers != nil || err == nil {
			t.Fatal("Sandbox built outside Windows")
		}
		return
	}
	if err != nil || providers["sandbox"] == nil {
		t.Fatal("build Sandbox", err)
	}
	cfg.Providers["sandbox"].WinSandbox.Trusted = false
	if _, err = buildWinSandboxProvider("sandbox", *cfg.Providers["sandbox"].WinSandbox, store); err == nil {
		t.Fatal("accepted untrusted Sandbox")
	}
}
