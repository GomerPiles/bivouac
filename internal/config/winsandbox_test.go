package config

import (
	"strings"
	"testing"
)

const winSandboxExample = `
[github]
url = "https://github.com/example-org"
app_client_id = "12345"
app_installation_id = 67890
private_key_secret = "app-key"
demand = "jit"
[providers.sandbox]
type = "winsandbox"
labels = ["self-hosted", "Windows", "X64", "bivouac-windows-sandbox"]
idle_pool = 1
[providers.sandbox.winsandbox]
experimental = true
memory_gb = 8
gpu = true
trusted = true
runner_archive = 'D:\Inputs\runner.zip'
runner_sha256 = 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
`

func TestWinSandboxConfig(t *testing.T) {
	c, err := Parse([]byte(winSandboxExample))
	if err != nil {
		t.Fatal(err)
	}
	w := c.Providers["sandbox"].WinSandbox
	if w == nil || w.Window != "minimized" || w.MemoryGB != 8 || !w.GPU || !w.Trusted || w.RunnerArchive == "" || len(w.RunnerSHA256) != 64 {
		t.Fatal("winsandbox settings not parsed", w)
	}
	if warn, limit := w.KernelPoolPercents(); warn != 25 || limit != 50 {
		t.Fatal("kernel pool defaults", warn, limit)
	}
	explicit := strings.Replace(winSandboxExample, "gpu = true", "gpu = true\nkernel_pool_warn_percent = 10\nkernel_pool_limit_percent = 90", 1)
	if c, err := Parse([]byte(explicit)); err != nil {
		t.Fatal(err)
	} else if warn, limit := c.Providers["sandbox"].WinSandbox.KernelPoolPercents(); warn != 10 || limit != 90 {
		t.Fatal("explicit kernel pool thresholds", warn, limit)
	}
	for name, text := range map[string]string{
		"invalid window":   winSandboxExample + "window = 'background'\n",
		"untrusted":        strings.Replace(winSandboxExample, "trusted = true", "trusted = false", 1),
		"no consent":       strings.Replace(winSandboxExample, "trusted = true", "", 1),
		"relative runner":  strings.Replace(winSandboxExample, `D:\Inputs\`, "", 1),
		"bad pin":          strings.Replace(winSandboxExample, "aaaa", "zzzz", 1),
		"not experimental": strings.Replace(winSandboxExample, "experimental = true", "experimental = false", 1),
		"memory missing":   strings.Replace(winSandboxExample, "memory_gb = 8", "", 1),
		"memory low":       strings.Replace(winSandboxExample, "memory_gb = 8", "memory_gb = 1", 1),
		"memory high":      strings.Replace(winSandboxExample, "memory_gb = 8", "memory_gb = 65", 1),
		"warn above limit": strings.Replace(winSandboxExample, "gpu = true", "kernel_pool_warn_percent = 60", 1),
		"warn equals":      strings.Replace(winSandboxExample, "gpu = true", "kernel_pool_warn_percent = 30\nkernel_pool_limit_percent = 30", 1),
		"limit too high":   strings.Replace(winSandboxExample, "gpu = true", "kernel_pool_limit_percent = 91", 1),
		"negative":         strings.Replace(winSandboxExample, "gpu = true", "kernel_pool_warn_percent = -1", 1),
		"missing table":    strings.Replace(winSandboxExample, "[providers.sandbox.winsandbox]\nexperimental = true\nmemory_gb = 8\ngpu = true\n", "", 1),
		"mixed with hcs":   winSandboxExample + "[providers.sandbox.hcs]\nexperimental = true\n",
		"under crosvm":     strings.Replace(winSandboxExample, `type = "winsandbox"`, `type = "crosvm"`, 1),
		"cache":            winSandboxExample + "[cache]\nenabled = true\n",
		"unknown key":      winSandboxExample + "networking = false\n",
	} {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
