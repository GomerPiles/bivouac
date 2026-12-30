package setup

import (
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func TestPreflightChecks(t *testing.T) {
	failure := errors.New("private diagnostic")
	for _, tc := range []struct {
		check   Check
		blocked bool
		want    string
	}{
		{hypervisorCheck(whpActive, false, false), false, "active hypervisor"},
		{hypervisorCheck(whpInactive, false, false), true, "SVM Mode"},
		{hypervisorCheck(whpInactive, false, true), true, "no active Windows hypervisor"},
		{hypervisorCheck(whpUnavailable, false, true), true, "API unavailable"},
		{hypervisorCheck(whpUnavailable, true, false), true, "hypervisor detected"},
		{WindowsGuests{Windows: "hcs"}.describeService("vmcompute", windows.SERVICE_RUNNING, nil), false, "running"},
		{WindowsGuests{Windows: "hcs"}.describeService("hns", windows.SERVICE_STOPPED, nil), true, "start"},
		{WindowsGuests{Windows: "hcs"}.describeService("hns", 0, windows.ERROR_SERVICE_DOES_NOT_EXIST), true, "missing"},
		{WindowsGuests{Windows: "hcs"}.describeService("hns", 0, failure), true, "permissions"},
		{sshCheck(false), true, "install"},
		{sshCheck(true), false, "ssh and scp"},
		{gpuCheck(1, nil), false, "untested"},
		{gpuCheck(0, failure), true, "vendor driver"},
	} {
		if tc.check.Blocked != tc.blocked || !strings.Contains(tc.check.Detail, tc.want) || strings.Contains(tc.check.Detail, failure.Error()) {
			t.Errorf("unexpected check %+v, want blocked=%t and %q", tc.check, tc.blocked, tc.want)
		}
	}
}

func TestSelectedPrerequisites(t *testing.T) {
	for _, g := range []WindowsGuests{{Windows: "hcs"}, {Windows: "sandbox"}, {Linux: true}, {Windows: "hcs", Linux: true}} {
		seen := map[string]bool{}
		for _, c := range g.Preflight() {
			seen[c.Name] = true
		}
		if seen["OpenSSH"] != g.Linux || seen["vmms"] != (g.Windows == "hcs") || seen["vmcompute"] != (g.Windows != "") || seen["hns"] != (g.Windows != "") {
			t.Errorf("unexpected checks for %+v: %v", g, seen)
		}
	}
}

func TestNestedHypervisorNeedsHostAction(t *testing.T) {
	other := func() uint32 { return 0 }
	if c := checkPlatform(whpInactive, true, false, other); !c.manual || c.repair != "" || !c.Blocked {
		t.Fatal(c)
	}
	if c := checkPlatform(whpActive, true, false, other); c.Blocked {
		t.Fatal(c)
	}
	if c := checkPlatform(whpInactive, true, false, func() uint32 { return 0x31237648 }); c.manual || !c.Blocked {
		t.Fatal(c)
	}
}

func TestPreflightLocalReport(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range (WindowsGuests{Windows: "sandbox", Linux: true}).Preflight() {
		if c.Name == "" || c.Detail == "" || seen[c.Name] || strings.ContainsAny(c.Detail, "\r\n\\") {
			t.Fatalf("invalid check %q", c.Name)
		}
		seen[c.Name] = true
	}
	for _, name := range []string{"Hypervisor", "vmcompute", "hns", "OpenSSH", "GPU", "Windows disk"} {
		if !seen[name] {
			t.Errorf("missing %s", name)
		}
	}
}
