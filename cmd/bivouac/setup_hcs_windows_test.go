//go:build windows && amd64

package main

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/guestagent"
	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/GomerPiles/bivouac/internal/vmhost"
)

func TestDescribeHCSHost(t *testing.T) {
	sizing := setup.Sizing{CPU: 8, MemoryGB: 8}
	info := vmhost.Info{
		MaxCPU: 8, MaxMemoryMB: 8192, Images: []string{"legacy", "missing", "current"},
		ImageContracts: map[string]int{"current": guestagent.WindowsContract, "missing": guestagent.WindowsContract},
		ImageGuests: map[string]vmhost.ImageGuest{
			"current": {Name: "guest", User: "runner"},
			"legacy":  {Name: "guest", User: "runner"},
		},
	}
	var out strings.Builder
	if err := describeHCSHost(&out, info, sizing); err != nil || !strings.Contains(out.String(), "current") ||
		strings.Contains(out.String(), "legacy") || strings.Contains(out.String(), "missing") {
		t.Fatal("unexpected compatible image list", out.String(), err)
	}
	chosen, err := (wizard{out: &out}).windowsImage(info, sizing)
	if err != nil || chosen.Image != "current" {
		t.Fatal("expected automatic selection", err)
	}
	info.MaxMemoryMB--
	if err := describeHCSHost(&out, info, sizing); err == nil || !strings.Contains(err.Error(), "8 GiB") {
		t.Fatal("missing capacity guidance", err)
	}
	info.MaxMemoryMB++
	delete(info.ImageGuests, "current")
	if err := describeHCSHost(&out, info, sizing); err == nil || !strings.Contains(err.Error(), "rebuild") {
		t.Fatal("missing agent compatibility guidance", err)
	}
	info.ImageGuests = nil
	if err := describeHCSHost(&out, info, sizing); err == nil || !strings.Contains(err.Error(), "guest identities") {
		t.Fatal("missing VM host compatibility guidance", err)
	}
}

func TestHCSImageSource(t *testing.T) {
	for _, bad := range []string{"", "images", `C:\`, `C:\a\..\b`, `D:\dir:other`, `\\server\share\image`, `\\?\D:\image`, `D:\NUL`} {
		if err := checkHCSPath(bad); err == nil || errors.Is(err, os.ErrNotExist) {
			t.Fatal("path reached the filesystem", bad, err)
		}
	}
	dir := t.TempDir()
	if _, err := findHCSImage(dir, ""); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("expected missing image", err)
	}
	if _, err := findHCSImage(dir, dir); err == nil {
		t.Fatal("accepted unprotected input")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 0 {
		t.Fatal("inspection modified the image directory")
	}
}
