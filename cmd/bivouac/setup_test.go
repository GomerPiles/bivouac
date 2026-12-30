//go:build windows && amd64

package main

import (
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/setup"
)

func TestPreviewSetup(t *testing.T) {
	for _, tc := range []struct {
		host hostinfo.Info
		want string
	}{
		{hostinfo.Info{CPUs: 12, MemoryBytes: 16<<30 - 1}, "8 vCPUs, 8 GiB RAM"},
		{hostinfo.Info{CPUs: 8, MemoryBytes: 13 << 30}, "4 vCPUs, 8 GiB RAM"},
		{hostinfo.Info{CPUs: 32, MemoryBytes: 64 << 30}, "8 vCPUs, 8 GiB RAM"},
	} {
		var out strings.Builder
		if err := previewSetup(tc.host, &out, setup.WindowsGuests{Windows: "hcs", Linux: true}); err != nil {
			t.Fatal(err)
		}
		if strings.Count(out.String(), tc.want) != 2 || !strings.Contains(out.String(), "1 shared guest slot") {
			t.Errorf("host %+v: %s", tc.host, out.String())
		}
	}
}

func TestPreviewSetupInsufficientCapacity(t *testing.T) {
	for _, host := range []hostinfo.Info{
		{CPUs: 12},
		{CPUs: 7, MemoryBytes: 16 << 30},
		{CPUs: 12, MemoryBytes: 13<<30 - 1},
	} {
		var out strings.Builder
		if err := previewSetup(host, &out, setup.WindowsGuests{Windows: "hcs", Linux: true}); err == nil || out.Len() != 0 {
			t.Errorf("host %+v: output %q, error %v", host, out.String(), err)
		}
	}
}
