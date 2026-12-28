package setup

import (
	"bytes"
	"reflect"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/hostinfo"
)

func TestSetupConfig(t *testing.T) {
	size, err := Size(hostinfo.Info{CPUs: 12, MemoryBytes: 16<<30 - 1})
	if err != nil {
		t.Fatal(err)
	}
	p, err := PoolFromConfig(poolSource())
	if err != nil {
		t.Fatal(err)
	}
	h := config.HCS{Image: "windows", GuestName: "image", GuestUser: "ciuser", RunnerDir: `C:\actions-runner`}
	hash := strings.Repeat("a", 64)
	l := config.Crosvm{
		Root: `D:\Instances`, User: "ciuser", Binary: `D:\Tools\crosvm.exe`, BinarySHA256: hash, GfxstreamSHA256: strings.Repeat("b", 64),
		QemuImg: `D:\Tools\qemu-img.exe`, BaselineName: "ci-linux", Baseline: `D:\Images\linux.raw`,
		Kernel: `D:\Images\vmlinuz`, KernelSHA256: hash, Initrd: `D:\Images\initrd.img`, InitrdSHA256: hash,
		Helper: `D:\Tools\helper`, SSHKey: `D:\Tools\identity`,
	}
	const id = "0123456789abcdef"
	data, err := size.Config(p, id, config.Provider{HCS: &h}, l)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := size.Config(p, id, config.Provider{HCS: &h}, l); err != nil || !bytes.Equal(again, data) {
		t.Fatal("config changed on rerun")
	}
	c, err := config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if !c.Cache.Enabled || !c.Cache.ReleaseProxy || !c.Cache.StoreUploads || c.Budget.JobTimeout.Duration <= 0 {
		t.Fatal("generated settings shadow parser defaults")
	}
	if c.Budget.MaxInstances != 1 || c.Budget.ReserveCPU != 4 || c.Budget.ReserveMemoryGB != 5 ||
		c.Providers["windows"].IdlePool != 0 || c.Providers["linux"].IdlePool != 0 {
		t.Fatal("unexpected host or idle budget")
	}
	h.Experimental, h.GPU, h.CPU, h.MemoryGB = true, true, 8, 8
	l.Experimental, l.GPU, l.CPU, l.MemoryGB = true, true, 8, 8
	if *c.Providers["windows"].HCS != h || *c.Providers["linux"].Crosvm != l {
		t.Fatal("provider setup changed guest inputs or ignored sizing")
	}
	if got, err := PoolFromConfig(c); err != nil || !reflect.DeepEqual(p, got) {
		t.Fatal("pool routing changed")
	}
	sandbox := config.Provider{WinSandbox: &config.WinSandbox{RunnerArchive: `D:\Inputs\runner.zip`, RunnerSHA256: hash}}
	if _, err := size.Config(p, id, sandbox, l); err == nil {
		t.Fatal("saved Sandbox without consent")
	}
	sandbox.WinSandbox.Trusted = true
	sandbox.WinSandbox.Window = "hidden"
	data, err = size.Config(p, id, sandbox, l)
	if err != nil {
		t.Fatal(err)
	}
	c, err = config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	w := c.Providers["windows"].WinSandbox
	if w == nil || w.Window != "hidden" || !w.Trusted || !w.GPU || w.MemoryGB != 8 || c.Cache.Enabled || c.Budget.MaxInstances != 1 || *c.Providers["linux"].Crosvm != l {
		t.Fatal("unexpected Sandbox profile")
	}
	if got, err := PoolFromConfig(c); err != nil || !reflect.DeepEqual(p, got) {
		t.Fatal("Sandbox changed pool routing")
	}
	l.KernelSHA256 = ""
	if data, err := size.Config(p, id, config.Provider{HCS: &h}, l); err == nil || data != nil {
		t.Fatal("generated an invalid config")
	}
}
