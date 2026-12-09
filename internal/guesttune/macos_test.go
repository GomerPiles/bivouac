package guesttune

import (
	"slices"
	"strings"
	"testing"
)

func TestPlanMacOSDefaultsTurnEveryGroupOff(t *testing.T) {
	p, err := MacOS().Plan(Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Keep) != 0 || !slices.Equal(p.Off, MacOS().GroupNames()) {
		t.Fatalf("keep %v off %v", p.Keep, p.Off)
	}
	if !slices.Contains(p.Disable, Service{"user", "com.apple.siriactionsd"}) || !slices.Contains(p.Disable, Service{"system", "com.apple.XProtect.daemon.scan"}) {
		t.Fatal("default plan misses measured services")
	}
	seen := map[Service]bool{}
	for _, s := range p.Disable {
		if seen[s] {
			t.Fatalf("%v disabled twice", s)
		}
		seen[s] = true
	}
}

func TestPlanMacOSKeepAndServiceOverrides(t *testing.T) {
	p, err := MacOS().Plan(Options{
		Keep:            []string{"spotlight", "sleep"},
		DisableServices: []string{"user/com.example.agent", "user/com.apple.chronod"},
		EnableServices:  []string{"user/com.apple.BiomeAgent"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Keep, []string{"spotlight", "sleep"}) || slices.Contains(p.Off, "spotlight") {
		t.Fatalf("keep %v off %v", p.Keep, p.Off)
	}
	for _, s := range p.Disable {
		if s.Label == "com.apple.corespotlightd" || s.Label == "com.apple.BiomeAgent" {
			t.Fatalf("%v should stay enabled", s)
		}
	}
	if !slices.Contains(p.Disable, Service{"user", "com.example.agent"}) || !slices.Equal(p.Enable, []Service{{"user", "com.apple.BiomeAgent"}}) {
		t.Fatalf("disable %v enable %v", p.Disable, p.Enable)
	}
	for _, c := range p.Commands {
		if slices.Contains(c.Argv, "mdutil") || slices.Contains(c.Argv, "pmset") {
			t.Fatalf("kept group command %v", c.Argv)
		}
	}
}

func TestPlanMacOSRejects(t *testing.T) {
	for _, o := range []Options{
		{Keep: []string{"bluetooth"}},
		{Keep: []string{"siri", "siri"}},
		{DisableServices: []string{"gui/com.apple.x"}},
		{DisableServices: []string{"user/com apple"}},
		{DisableServices: []string{"user/../x"}},
		{DisableServices: []string{"user/a", "user/a"}},
		{EnableServices: []string{"system/a", "system/a"}},
		{DisableServices: []string{"user/a"}, EnableServices: []string{"user/a"}},
	} {
		if _, err := MacOS().Plan(o); err == nil {
			t.Errorf("%+v accepted", o)
		}
	}
}

func TestPlanSHA256TracksProfile(t *testing.T) {
	a, _ := MacOS().Plan(Options{})
	b, _ := MacOS().Plan(Options{})
	c, _ := MacOS().Plan(Options{Keep: []string{"siri"}})
	if a.SHA256() != b.SHA256() || a.SHA256() == c.SHA256() || len(a.SHA256()) != 64 {
		t.Fatal("profile fingerprint is not stable and specific")
	}
}

func TestArgv(t *testing.T) {
	if got := LaunchctlArgv(Service{"user", "com.apple.x"}, 501, false); !slices.Equal(got, []string{"launchctl", "disable", "gui/501/com.apple.x"}) {
		t.Fatal(got)
	}
	if got := LaunchctlArgv(Service{"system", "com.apple.y"}, 501, true); !slices.Equal(got, []string{"sudo", "-n", "launchctl", "enable", "system/com.apple.y"}) {
		t.Fatal(got)
	}
	if got := PrintArgv(Service{"system", "com.apple.y"}, 501); !slices.Equal(got, []string{"sudo", "-n", "launchctl", "print", "system/com.apple.y"}) {
		t.Fatal(got)
	}
	c := Command{Sudo: true, Argv: []string{"mdutil", "-a", "-i", "off"}}
	if got := c.GuestArgv(); !slices.Equal(got, []string{"sudo", "-n", "mdutil", "-a", "-i", "off"}) || len(c.Argv) != 4 {
		t.Fatal(got)
	}
}

func TestRunningPID(t *testing.T) {
	running := "gui/501/com.apple.x = {\n\tactive count = 1\n\tstate = running\n\tpid = 180\n}\n"
	if RunningPID([]byte(running)) != 180 {
		t.Fatal("pid not found")
	}
	if RunningPID([]byte("gui/501/com.apple.x = {\n\tstate = not running\n}\n")) != 0 {
		t.Fatal("stopped service reported running")
	}
}

func TestIdlePercent(t *testing.T) {
	out := strings.Join([]string{
		"Processes: 557 total",
		"CPU usage: 5.55% user, 25.92% sys, 68.51% idle ",
		"Processes: 557 total",
		"CPU usage: 2.7% user, 1.68% sys, 96.24% idle ",
	}, "\n")
	if v, err := IdlePercent([]byte(out)); err != nil || v != 96.24 {
		t.Fatal(v, err)
	}
	for _, bad := range []string{"", "CPU usage: 1% user", "CPU usage: x% idle", "CPU usage: 101% idle"} {
		if _, err := IdlePercent([]byte(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
