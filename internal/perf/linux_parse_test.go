package perf

import (
	"strings"
	"testing"
)

func TestLinuxCountersExcludeGuestDoubleCountAndIOWait(t *testing.T) {
	stat := "cpu 10 0 20 30 5 2 3 4 9 1\ncpu0 10 0 20 30 5 2 3 4 9 1\ncpu2 1 2 3 4\n"
	c, err := parseLinux(strings.NewReader(stat), strings.NewReader("MemTotal: 1000 kB\nMemAvailable: 600 kB\n"))
	want := cpuTime{busy: 39, total: 74, iowait: stallCounter{5, true}, steal: stallCounter{4, true}}
	if err != nil || len(c.cpu) != 2 || c.cpu[0] != want || c.cpu[1] != (cpuTime{id: 2, busy: 6, total: 10}) || c.total != 1024000 || c.available != 614400 {
		t.Fatal(c, err)
	}
	for _, memory := range []string{"MemTotal: 100 kB\n", "MemTotal: 100 kB\nMemAvailable: 101 kB\n", "MemTotal: 100 kB\nMemAvailable: 10 bytes\n"} {
		if _, err := parseLinux(strings.NewReader("cpu0 1 2 3 4\n"), strings.NewReader(memory)); err == nil {
			t.Fatal("invalid memory accepted")
		}
	}
}

func TestParsePressureTotals(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		want        pressureTotals
	}{
		{"both", "some avg10=0.04 avg60=0.03 avg300=0.10 total=123\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n", pressureTotals{stallCounter{123, true}, stallCounter{0, true}}},
		{"missing full", "some avg10=42.00 avg60=0.01 avg300=0.03 total=310\n", pressureTotals{some: stallCounter{310, true}}},
		{"negative and malformed", "some total=-3\nfull total=abc\n", pressureTotals{}},
		{"missing and overflow", "some avg10=0.00\nfull total=18446744073709551616\n", pressureTotals{}},
		{"duplicate totals", "some total=12 total=11\nfull total=5\n", pressureTotals{full: stallCounter{5, true}}},
		{"duplicate lines", "some total=12\nsome total=13\nfull total=5\n", pressureTotals{full: stallCounter{5, true}}},
		{"unrecognized lines", "\nother total=5\n", pressureTotals{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := parsePressure(strings.NewReader(tc.input)); got != tc.want {
				t.Fatalf("pressure totals = %+v, want %+v", got, tc.want)
			}
		})
	}
}
