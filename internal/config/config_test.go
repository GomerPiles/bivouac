package config

import (
	"slices"
	"strings"
	"testing"
)

func TestMachineOptionsParse(t *testing.T) {
	text := strings.Replace(Example, "# [providers.macos.vz.machine]\n# display = { width = 1920, height = 1080, ppi = 144 }\n# disk_sync = \"full\"", "[providers.macos.vz.machine]\ndisplay = { width = 1920, height = 1080, ppi = 144 }\ndisk_sync = \"full\"", 1)
	c, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if m := c.Providers["macos"].VZ.Machine; m != (Machine{Display: Display{Width: 1920, Height: 1080, PPI: 144}, DiskSync: "full"}) {
		t.Fatalf("machine = %+v", m)
	}
}

func TestExampleParses(t *testing.T) {
	c, err := Parse([]byte(Example))
	if err != nil {
		t.Fatal(err)
	}
	p := c.Providers["macos"]
	if p.VZ.HostVMLimit != 2 {
		t.Fatalf("defaults not applied: %+v", p.VZ)
	}
	if c.Budget.JobTimeout.Hours() != 2 {
		t.Fatalf("job_timeout = %s", c.Budget.JobTimeout)
	}
}

func TestIsolatedContainersConfiguration(t *testing.T) {
	for _, engine := range []string{"docker", "podman"} {
		c, err := Parse([]byte(Example + "\n[providers.macos.vz.containers]\nengine = \"" + engine + "\"\nbaseline = \"ci-linux-engine\"\ncpu = 2\nmemory_gb = 2\nhelper = \"/opt/bivouac/linux-arm64\"\n"))
		if err != nil {
			t.Fatal(err)
		}
		p := c.Providers["macos"]
		p.VZ.BootstrapShare = "/tmp"
		if c.Validate() == nil {
			t.Fatal("accepted host share")
		}
		p.VZ.BootstrapShare = ""
		c.Cache = Cache{Enabled: true, GuestHost: "192.168.64.1", Listen: "0.0.0.0:0", MaxGB: 4, MaxObjectMB: 1}
		if c.Validate() == nil {
			t.Fatal("accepted gateway cache exception")
		}
		c.Cache = Cache{}
		p.VZ.Containers.Engine = "host"
		if c.Validate() == nil {
			t.Fatal("accepted host engine")
		}
		p.VZ.Containers.Engine = engine
		p.VZ.Containers.Baseline = "bivouac-linux"
		if c.Validate() == nil {
			t.Fatal("accepted owned prefix baseline")
		}
		p.VZ.Containers.Baseline = "ci-linux-engine"
		p.VZ.CPU = 0
		if c.Validate() == nil {
			t.Fatal("accepted unknown pair resource size")
		}
	}
}

func TestRejects(t *testing.T) {
	cases := map[string]string{
		"unknown key":      strings.Replace(Example, "reserve_cpu", "reserve_cpus", 1),
		"baseline prefix":  strings.Replace(Example, `baseline = "ci-macos"`, `baseline = "bivouac-base"`, 1),
		"scaleset prefix":  strings.Replace(Example, `scaleset = "bivouac-macos-experimental"`, `scaleset = "macos"`, 1),
		"foreign slots":    strings.Replace(Example, `foreign_slots = 1`, `foreign_slots = 2`, 1),
		"missing key":      strings.Replace(Example, `private_key_secret = "github-app-key"`, ``, 1),
		"bad url":          strings.Replace(Example, `https://github.com/example-org`, `http://github.com/example-org`, 1),
		"negative timeout": strings.Replace(Example, `job_timeout = "2h"`, `job_timeout = "-2h"`, 1),
		"negative idle":    strings.Replace(Example, `idle_timeout = "10m"`, `idle_timeout = "-1s"`, 1),
		"vz cpu":           strings.Replace(Example, `cpu = 6`, `cpu = -1`, 1),
		"vz memory":        strings.Replace(Example, `memory_gb = 8`+"\n"+`host_vm_limit`, `memory_gb = 4096`+"\n"+`host_vm_limit`, 1),
		"vz runner_dir":    strings.Replace(Example, `memory_gb = 8`+"\n", `memory_gb = 8`+"\n"+`runner_dir = "/Users/admin/actions-runner"`+"\n", 1),
		"machine display":  strings.Replace(Example, "# [providers.macos.vz.machine]\n# display = { width = 1920, height = 1080, ppi = 144 }", "[providers.macos.vz.machine]\ndisplay = { width = 1920 }", 1),
		"machine sync":     strings.Replace(Example, "# [providers.macos.vz.machine]\n# display = { width = 1920, height = 1080, ppi = 144 }\n# disk_sync = \"full\"", "[providers.macos.vz.machine]\ndisk_sync = \"unsafe\"", 1),
	}
	for name, text := range cases {
		if _, err := Parse([]byte(text)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestJITPoolConfiguration(t *testing.T) {
	cfg, err := Parse([]byte(Example))
	if err != nil {
		t.Fatal(err)
	}
	cfg.GitHub.Demand = DemandJIT
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, labels := range [][]string{{"tartelet"}, {"bivouac-experimental", ""}, {"bivouac-experimental", "BIVOUAC-EXPERIMENTAL"}} {
		p := cfg.Providers["macos"]
		p.Labels = labels
		cfg.Providers["macos"] = p
		if err := cfg.Validate(); err == nil {
			t.Fatalf("accepted unsafe/invalid JIT labels: %v", labels)
		}
	}
	p := cfg.Providers["macos"]
	p.Labels = []string{"bivouac-experimental"}
	p.IdlePool = 0
	cfg.Providers["macos"] = p
	if err := cfg.Validate(); err == nil {
		t.Fatal("accepted pool that cannot receive jobs")
	}
	p.IdlePool = 2
	cfg.Providers["macos"] = p
	if err := cfg.Validate(); err == nil {
		t.Fatal("accepted pool exceeding budget")
	}
}

func TestCacheConfiguration(t *testing.T) {
	good := Example + "\n[cache]\nenabled = true\nguest_host = \"127.0.0.1\"\nmax_gb = 4\nmax_object_mb = 512\n"
	cfg, err := Parse([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Cache.Enabled || cfg.Cache.Listen != "127.0.0.1:0" {
		t.Fatalf("cache listen default %q, want loopback", cfg.Cache.Listen)
	}
	if explicit, err := Parse([]byte(good + "listen = \"127.0.0.1:8443\"\n")); err != nil || explicit.Cache.Listen != "127.0.0.1:8443" {
		t.Fatalf("explicit listen not kept: %v", err)
	}
	if !cfg.Cache.StoreUploads || !cfg.Cache.ReleaseProxy {
		t.Fatalf("vz cache defaults = %+v, want upload storage and release proxy on", cfg.Cache)
	}
	if off, err := Parse([]byte(good + "store_uploads = false\nrelease_proxy = false\n")); err != nil || off.Cache.StoreUploads || off.Cache.ReleaseProxy {
		t.Fatalf("explicit off not kept: %v", err)
	}
	if bare, err := Parse([]byte(Example)); err != nil || !bare.Cache.Enabled || !bare.Cache.ReleaseProxy || !bare.Cache.StoreUploads || bare.Cache.MaxGB != 20 {
		t.Fatalf("omitted [cache] should enable every vz cache feature: %v", err)
	}
	if disabled, err := Parse([]byte(Example + "\n[cache]\nenabled = false\n")); err != nil || disabled.Cache.Enabled || disabled.Cache.ReleaseProxy || disabled.Cache.StoreUploads {
		t.Fatalf("disabled cache kept features on: %v", err)
	}
	if hcs, err := Parse([]byte(hcsExample)); err != nil || !hcs.Cache.Enabled || !hcs.Cache.ReleaseProxy || hcs.Cache.StoreUploads {
		t.Fatalf("HCS defaults must leave unvalidated upload storage off: %v", err)
	}
	if cfg.Cache.ContainerImages {
		t.Fatal("container image caching must be opt-in")
	}
	if images, err := Parse([]byte(good + "release_proxy = true\ncontainer_images = true\n")); err != nil || !images.Cache.ContainerImages {
		t.Fatal("enabled container image caching rejected", err)
	}
	if images, err := Parse([]byte(good + "container_images = true\n")); err != nil || !images.Cache.ReleaseProxy {
		t.Fatal("container image caching should use the default release proxy", err)
	}
	if _, err = Parse([]byte(good + "release_proxy = false\ncontainer_images = true\n")); err == nil {
		t.Fatal("container image caching accepted without the release proxy")
	}
	if _, err = Parse([]byte(Example + "\n[cache]\nenabled = false\ncontainer_images = true\n")); err == nil {
		t.Fatal("container image caching accepted with the cache off")
	}
	for _, bad := range []Cache{{ReleaseProxy: true}, {StoreUploads: true}, {Enabled: true, GuestHost: "not-an-ip", Listen: "0.0.0.0:0", MaxGB: 4, MaxObjectMB: 512}, {Enabled: true, GuestHost: "192.168.64.1", Listen: "bad", MaxGB: 4, MaxObjectMB: 512}, {Enabled: true, GuestHost: "192.168.64.1", Listen: "0.0.0.0:0", MaxGB: 4, MaxObjectMB: 8192}} {
		cfg.Cache = bad
		if cfg.Validate() == nil {
			t.Fatal("invalid cache config accepted")
		}
	}
}

func TestNestedVirtualizationParses(t *testing.T) {
	text := Example + "\n[providers.macos.vz.machine]\nnested_virtualization = true\n"
	c, err := Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Providers["macos"].VZ.Machine.NestedVirtualization {
		t.Fatal("nested_virtualization not parsed")
	}
}

func TestScaleSetLabels(t *testing.T) {
	cfg, err := Parse([]byte(Example))
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Providers["macos"]
	p.ScaleSetLabels = []string{"self-hosted", "bivouac-lt-a"}
	cfg.Providers["macos"] = p
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	if got := p.ScaleSetLabelNames(); !slices.Equal(got, []string{"bivouac-macos-experimental", "self-hosted", "bivouac-lt-a"}) {
		t.Fatalf("labels %q", got)
	}
	for _, labels := range [][]string{{""}, {" padded"}, {"BIVOUAC-MACOS-EXPERIMENTAL"}, {"a", "A"}, slices.Repeat([]string{"x"}, 100)} {
		p.ScaleSetLabels = labels
		cfg.Providers["macos"] = p
		if err := cfg.Validate(); err == nil {
			t.Fatalf("accepted invalid scale set labels: %q", labels)
		}
	}
}

func TestMacOSCacheUsesOnlyLoopbackTransport(t *testing.T) {
	base := Example + "\n[cache]\nenabled = true\n"
	cfg, err := Parse([]byte(base))
	if err != nil || !cfg.Cache.loopback() {
		t.Fatal("macOS cache lacks loopback defaults")
	}
	for _, setting := range []string{"listen = '0.0.0.0:0'", "listen = 'localhost:0'", "guest_host = '192.168.64.1'", "guest_host = 'localhost'"} {
		if _, err := Parse([]byte(base + setting + "\n")); err == nil {
			t.Fatal("macOS NIC cache exception accepted")
		}
	}
	cfg.Providers["macos"].VZ.BootstrapShare = "/tmp"
	if err := cfg.Validate(); err != nil {
		t.Fatal("read-only bootstrap share was conflated with network isolation", err)
	}
}
