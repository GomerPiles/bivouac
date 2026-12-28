package crosvm

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/linuxguest"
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

type cloudStartupFixture struct {
	startupFixture
	attempts int
}

func (f *cloudStartupFixture) Input(_ context.Context, _ string, args []string, _ []byte) ([]byte, error) {
	f.attempts++
	for _, arg := range args {
		if path, ok := strings.CutPrefix(arg, "UserKnownHostsFile=\""); ok {
			path = strings.TrimSuffix(path, "\"")
			if err := os.WriteFile(filepath.FromSlash(path), []byte(filepath.Base(path)), 0600); err != nil {
				return nil, err
			}
			if f.attempts == 1 {
				return nil, f.failure
			}
			f.path = filepath.Base(path)
			return f.probe, nil
		}
	}
	return nil, errors.New("missing quoted known_hosts path")
}

func TestCloudFirstSSH(t *testing.T) {
	_, r := fixture(t)
	r.Seed = "seed"
	f := &cloudStartupFixture{startupFixture: startupFixture{failure: provider.SSHAuthentication, probe: []byte("absent\n")}}
	dir := filepath.Join(t.TempDir(), "user with spaces")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	g := &SSHGuest{opts: SSHOptions{StateDir: dir}, commands: f}
	probe, err := g.probeHelper(t.Context(), r)
	if err != nil || string(probe) != "absent\n" || f.attempts != 2 {
		t.Fatal("did not retry initial Ubuntu login", err)
	}
	file := filepath.Join(dir, r.Meta.InstanceID+".known_hosts")
	if data, err := os.ReadFile(file); err != nil || string(data) != f.path {
		t.Fatal("did not pin the successful SSH handshake")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal("provisional file leaked")
	}
	for _, scp := range []bool{true, false} {
		args, err := g.arguments(r, scp)
		if err != nil || !slices.Contains(args, "UserKnownHostsFile=\""+filepath.ToSlash(file)+"\"") || !slices.Contains(args, "StrictHostKeyChecking=yes") {
			t.Fatal("subsequent SSH commands must use the pin", err)
		}
	}
	g.helperSHA256 = strings.Repeat("a", 64)
	g.commands = &startupFixture{probe: []byte(g.helperSHA256 + "  " + linuxguest.PreparedHelper + "\n")}
	if err := g.Ready(t.Context(), r); err == nil || !strings.Contains(err.Error(), "fresh cloud image") {
		t.Fatal("seeded boot reused a prepared image", err)
	}
}

func TestCloudSSHRejectsHostKeyFailure(t *testing.T) {
	_, r := fixture(t)
	r.Seed = "seed"
	f := &cloudStartupFixture{startupFixture: startupFixture{failure: provider.SSHHostKey}}
	dir := t.TempDir()
	g := &SSHGuest{opts: SSHOptions{StateDir: dir}, commands: f}
	if _, err := g.probeHelper(t.Context(), r); !errors.Is(err, provider.SSHHostKey) || f.attempts != 1 {
		t.Fatal("host key failure retried")
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("failed SSH handshake committed a key")
	}
}

func TestCloudRefusesUnverifiedUpload(t *testing.T) {
	_, r := fixture(t)
	r.Seed = "seed"
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, r.Meta.InstanceID+".known_hosts"), []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	f := &startupFixture{probe: []byte("absent\n")}
	g := &SSHGuest{opts: SSHOptions{StateDir: dir}, ssh: "ssh", scp: "scp", commands: f, helperSHA256: strings.Repeat("a", 64)}
	if err := g.Ready(t.Context(), r); err == nil || !strings.Contains(err.Error(), "digest differs") || f.uploads != 1 || f.prepares > 0 {
		t.Fatal("did not reject an unverified helper before provisioning", err)
	}
}
