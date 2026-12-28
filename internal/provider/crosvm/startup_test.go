package crosvm

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/command"
	"github.com/GomerPiles/bivouac/internal/linuxguest"
	"github.com/GomerPiles/bivouac/internal/runner"
)

type gpuCommands struct {
	startupFixture
	report string
}

func (f *gpuCommands) Input(ctx context.Context, binary string, args []string, input []byte) ([]byte, error) {
	_, bounded := ctx.Deadline()
	if !bounded || binary != "ssh" || !slices.Equal(args[len(args)-3:], []string{"ciuser@127.0.0.1", "/bin/bash", "-s"}) ||
		len(input) == 0 || string(input) != gpuProbe {
		return nil, errors.New("unexpected GPU probe command")
	}
	return []byte(f.report), f.failure
}

func TestGPUProbeRequiresConfirmedReadback(t *testing.T) {
	_, r := fixture(t)
	f := &gpuCommands{report: "gfxstream-readback-ok\n"}
	g := &SSHGuest{opts: SSHOptions{StateDir: t.TempDir(), User: "ciuser"}, ssh: "ssh", commands: f}
	ctx := t.Context()
	if err := g.ExerciseGPU(ctx, r); err != nil {
		t.Fatal(err)
	}
	f.failure = &command.ExitError{Name: "ssh", Code: 102}
	if err := g.ExerciseGPU(ctx, r); err == nil || !strings.Contains(err.Error(), "device lost") {
		t.Fatalf("device loss reported as %v", err)
	}
	f.failure = &command.ExitError{Name: "ssh", Code: 105}
	if err := g.ExerciseGPU(ctx, r); err == nil || !strings.Contains(err.Error(), "mapped process exit") {
		t.Fatalf("missing process exit reported as %v", err)
	}
	f.failure = nil
	for _, report := range []string{"", "gfxstream-readback-ok\nuntrusted"} {
		f.report = report
		if err := g.ExerciseGPU(ctx, r); err == nil || strings.Contains(err.Error(), "untrusted") {
			t.Fatalf("invalid report accepted or disclosed: %v", err)
		}
	}
	r.GPU = false
	f.report = "gfxstream-readback-ok\n"
	if g.ExerciseGPU(ctx, r) == nil {
		t.Fatal("GPU probe succeeded without a GPU")
	}
}

type startupFixture struct {
	probe                    []byte
	failure                  error
	uploads, chmod, prepares int
	path                     string
	bad                      bool
	runtimeReply             string
	runtimeHelper            string
}

func (f *startupFixture) Output(_ context.Context, binary string, args []string) ([]byte, error) {
	if binary == "scp" {
		f.uploads++
		return nil, nil
	}
	if strings.Contains(strings.Join(args, " "), "chmod 700 bivouac-guest") {
		f.chmod++
		return nil, nil
	}
	return nil, errors.New("unexpected startup command")
}
func (f *startupFixture) OutputLimit(_ context.Context, _ string, args []string, _ int) ([]byte, error) {
	if args[len(args)-1] == "runner-capability" {
		if f.runtimeReply == "legacy" {
			return nil, nil
		}
		return []byte(linuxguest.RunnerCapability), nil
	}
	return nil, errors.New("unexpected startup output")
}
func (f *startupFixture) InputStream(_ context.Context, binary string, args []string, input io.Reader, limit int) ([]byte, error) {
	data, err := io.ReadAll(input)
	if binary != "ssh" || limit != 128 || err != nil || !strings.HasSuffix(string(data), "\narchive") || args[len(args)-1] != "install-runner" || f.prepares != 0 {
		return nil, errors.New("unexpected runner delivery")
	}
	f.runtimeHelper = args[len(args)-4]
	return []byte(f.runtimeReply), nil
}
func (f *startupFixture) Input(_ context.Context, _ string, args []string, input []byte) ([]byte, error) {
	if string(input) == linuxguest.PreparedHelperProbe {
		return f.probe, f.failure
	}
	if args[len(args)-1] != "prepare" {
		return nil, errors.New("unexpected startup input")
	}
	f.prepares++
	f.path = args[len(args)-4]
	var cfg linuxguest.GuestConfig
	want := linuxguest.RunnerBase
	if f.runtimeReply != "" {
		want = linuxguest.ManagedRunnerDir
	}
	if json.Unmarshal(input, &cfg) != nil || cfg.Profile != linuxguest.Crosvm || cfg.RunnerDir != want {
		return nil, errors.New("invalid fixture config")
	}
	cfg.BootID = "12345678-1234-1234-1234-123456789abc"
	if f.bad {
		cfg.Name = "foreign"
	}
	return json.Marshal(linuxguest.GuestPreparation{Config: cfg, DNSReused: true, BlockQueue: true, VolatileJournal: true, ScratchDisk: true, TotalMS: 1})
}

func TestSSHRunnerDelivery(t *testing.T) {
	_, r := fixture(t)
	a := runner.Archive{Version: "2.300.0", Size: 7, SHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("archive"))), Path: filepath.Join(t.TempDir(), "runner")}
	if err := os.WriteFile(a.Path, []byte("archive"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := runner.WithArchive(t.Context(), a)
	for _, reply := range []string{"invalid", "legacy", a.Version} {
		f := &startupFixture{runtimeReply: reply, probe: []byte(a.SHA256 + "  " + linuxguest.PreparedHelper + "\n")}
		g := &SSHGuest{opts: SSHOptions{StateDir: t.TempDir(), User: "ciuser"}, ssh: "ssh", commands: f, helperSHA256: a.SHA256}
		err := g.Ready(ctx, r)
		if reply == "legacy" {
			if !errors.As(err, &runner.IncompatibleHelper{}) || f.runtimeHelper != "" || f.prepares != 0 {
				t.Fatal("sent archive to old helper", err)
			}
			continue
		}
		if f.runtimeHelper != linuxguest.PreparedHelper || (err == nil) != (reply == a.Version) || runner.IsInvalid(err) != (reply == "invalid") || (f.prepares == 1) != (reply == a.Version) {
			t.Fatal("unexpected SSH runner preparation", err, f.runtimeHelper, f.prepares)
		}
	}
}

func TestPreparedHelperReuseAndFallback(t *testing.T) {
	for _, kind := range []string{"match", "missing", "different", "transport", "bad-report"} {
		t.Run(kind, func(t *testing.T) {
			_, r := fixture(t)
			hash := strings.Repeat("a", 64)
			f := &startupFixture{probe: []byte(hash + "  " + linuxguest.PreparedHelper + "\n")}
			switch kind {
			case "missing":
				f.probe = []byte("absent\n")
			case "different":
				f.probe = []byte(strings.Repeat("b", 64) + "  " + linuxguest.PreparedHelper + "\n")
			case "transport":
				f.failure = errors.New("synthetic transport failure")
			case "bad-report":
				f.bad = true
			}
			g := &SSHGuest{opts: SSHOptions{StateDir: filepath.Join(t.TempDir(), "ssh"), Helper: "fixture-helper", User: "ciuser"}, ssh: "ssh", scp: "scp", commands: f, helperSHA256: hash}
			err := g.Ready(context.Background(), r)
			if (err != nil) != (kind == "transport" || kind == "bad-report") {
				t.Fatal("readiness result differs", err)
			}
			if kind == "transport" {
				if f.uploads+f.prepares != 0 {
					t.Fatal("transport failure caused mutation")
				}
				return
			}
			if kind == "match" || kind == "bad-report" {
				if f.uploads+f.chmod != 0 || f.path != linuxguest.PreparedHelper {
					t.Fatal("matching helper was uploaded or wrong helper ran")
				}
			} else if f.uploads != 1 || f.chmod != 1 || f.path != "./bivouac-guest" {
				t.Fatal("fallback did not use fresh uploaded helper")
			}
		})
	}
}
