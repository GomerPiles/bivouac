package guesttune

import (
	"slices"
	"testing"
)

func TestPlanLinux(t *testing.T) {
	p, err := Linux().Plan(Options{Keep: []string{"snap"}, DisableServices: []string{"system/example.timer"}, EnableServices: []string{"system/fstrim.timer"}})
	if err != nil {
		t.Fatal(err)
	}
	if p.OS != "linux" || !slices.Equal(p.Keep, []string{"snap"}) || slices.Contains(p.Off, "snap") || len(p.Commands) != 0 {
		t.Fatalf("plan %+v", p)
	}
	labels := Labels(p.Disable)
	if !slices.Contains(labels, "apt-daily.timer") || !slices.Contains(labels, "example.timer") || slices.Contains(labels, "snapd.service") || slices.Contains(labels, "fstrim.timer") {
		t.Fatalf("disable %v", labels)
	}
	for _, g := range Linux().Groups {
		for _, s := range g.Services {
			if s.Domain != "system" || !ValidUnit(s.Label) {
				t.Fatalf("group %s has invalid unit %v", g.Name, s)
			}
		}
	}
	m, _ := MacOS().Plan(Options{})
	l, _ := Linux().Plan(Options{})
	if m.SHA256() == l.SHA256() {
		t.Fatal("profiles share a fingerprint")
	}
}

func TestPlanLinuxRejects(t *testing.T) {
	for _, o := range []Options{
		{Keep: []string{"siri"}},
		{DisableServices: []string{"user/apt-daily.timer"}},
		{DisableServices: []string{"system/apt-daily"}},
		{DisableServices: []string{"system/../x.service"}},
		{DisableServices: []string{"system/-x.service"}},
		{DisableServices: []string{"system/a b.service"}},
	} {
		if _, err := Linux().Plan(o); err == nil {
			t.Errorf("%+v accepted", o)
		}
	}
	if _, err := ForOS("windows"); err == nil {
		t.Fatal("windows profile accepted")
	}
}
