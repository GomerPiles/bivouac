package crosvm

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/provider"
)

func TestCloudLaunch(t *testing.T) {
	opts, _ := fixture(t)
	opts.Name = "setup"
	opts.CloudRoot = true
	opts.Seed = filepath.Join(t.TempDir(), "cidata.img")
	b := make([]byte, 4<<20)
	opts.SeedSHA256 = fmt.Sprintf("%x", sha256.Sum256(b))
	if err := os.WriteFile(opts.Seed, b, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(opts.Baseline, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := verifyLaunchInputs(opts); err != nil {
		t.Fatal(err)
	}
	r := recordFor(t, opts, "1234abcd")
	args, _, err := Launch(opts, r)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(args, opts.Seed+",ro") || !strings.Contains(args[slices.Index(args, "--params")+1], "root=/dev/vda1 ") || !strings.Contains(strings.Join(args, " "), "ds=nocloud") {
		t.Fatal("missing fixed seed launch")
	}
	opts.SeedSHA256 = strings.Repeat("0", 64)
	if verifyLaunchInputs(opts) == nil {
		t.Fatal("changed seed accepted")
	}
	if _, _, err := Launch(opts, r); !errors.Is(err, provider.ErrNotOwned) {
		t.Fatal("changed intent allowed")
	}
	opts.Name = "linux"
	if opts.Validate() == nil {
		t.Fatal("attached seed outside setup")
	}
	opts.Seed, opts.SeedSHA256 = "", ""
	args, _, err = Launch(opts, recordFor(t, opts, "1234abcd"))
	if err != nil || strings.Contains(strings.Join(args, " "), "nocloud") || !strings.Contains(strings.Join(args, " "), "root=/dev/vda1 ") {
		t.Fatal("bad prepared boot", err)
	}
}
