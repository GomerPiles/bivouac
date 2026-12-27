//go:build integration

package winsandbox

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/GomerPiles/bivouac/internal/command"
	"github.com/GomerPiles/bivouac/internal/wsb"
	"golang.org/x/sys/windows"
)

// This lab never requests a GitHub registration. Leave records in the
// caller's unique lab directory on uncertain cleanup, including test timeout.
func TestOfflineSandbox(t *testing.T) {
	dir := os.Getenv("BIVOUAC_SANDBOX_LAB")
	if dir == "" {
		t.Skip("requires isolated BIVOUAC_SANDBOX_LAB")
	}
	if !filepath.IsAbs(dir) || windows.GetCurrentProcessToken().IsElevated() {
		t.Fatal("use a fresh absolute directory and an ordinary interactive user")
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	opts := Options{Dir: dir, MemoryMB: 4096, GPU: true, Trusted: true,
		Executable: os.Getenv("BIVOUAC_EXE"), RunnerArchive: os.Getenv("BIVOUAC_SANDBOX_RUNNER"), RunnerSHA256: os.Getenv("BIVOUAC_SANDBOX_SHA256"),
		Limits: Limits{WarnPercent: 25, LimitPercent: 50}, ReadPool: ReadPool, Resolve: func() (Client, error) { return wsb.New(command.Native{}) }}
	if err := Probe(t.Context(), opts); err != nil {
		t.Fatal(err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("record or staged inputs left after cleanup", err)
	}
}
