package vz

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/linuxguest"
	"github.com/GomerPiles/bivouac/internal/perf"
	"github.com/GomerPiles/bivouac/internal/runner"
)

// Exercise the wrapper's real child process and recorder together, including
// an official-listener failure. The fixture never registers or launches a VM.
func TestGuestWrapperOwnsSamplerAndPreservesListenerExit(t *testing.T) {
	directory, runner := t.TempDir(), filepath.Join(t.TempDir(), "runner with spaces")
	if err := os.MkdirAll(filepath.Join(runner, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	listener := filepath.Join(runner, "bin", "Runner.Listener")
	fixture := "#!/bin/sh\nwhile [ ! -f \"$BIVOUAC_TEST_DIRECTORY/finish\" ]; do sleep 0.05; done\nexit 7\n"
	if err := os.WriteFile(listener, []byte(fixture), 0o700); err != nil { // #nosec G306 -- Executable synthetic listener fixture in t.TempDir().
		t.Fatal(err)
	}
	t.Setenv("BIVOUAC_TEST_DIRECTORY", directory)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done, stopped := make(chan error, 1), make(chan struct{})
	go func() { defer close(stopped); done <- runGuest(ctx, "run", directory, runner, &bytes.Buffer{}) }()
	defer func() { cancel(); <-stopped }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		data, _ := os.ReadFile(filepath.Join(directory, "listener.pid"))
		pid, _ := strconv.Atoi(string(data))
		if pid > 0 && syscall.Kill(pid, 0) == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("listener identity unavailable")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(directory, perf.FileName)); !os.IsNotExist(err) {
		t.Fatal("idle listener generated a job report")
	}
	var output bytes.Buffer
	if err := runGuest(ctx, "hook", directory, runner, &output); err != nil {
		t.Fatal(err)
	}
	if err := runGuest(ctx, "hook-completed", directory, runner, &output); err != nil {
		t.Fatal(err)
	}
	report, err := perf.ReadReport(directory)
	if err != nil || !report.Complete || !strings.Contains(output.String(), "final_sample=true") {
		t.Fatal("guest hooks did not flush numeric telemetry", report, err, output.String())
	}
	if err := os.WriteFile(filepath.Join(directory, "finish"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	err = <-done
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 7 {
		t.Fatal("wrapper lost official runner exit", err)
	}
	before, _ := os.ReadFile(filepath.Join(directory, perf.FileName))
	time.Sleep(50 * time.Millisecond)
	after, _ := os.ReadFile(filepath.Join(directory, perf.FileName))
	if !bytes.Equal(before, after) {
		t.Fatal("recorder outlived listener")
	}
}

func TestShellBootstrapHooksAndWrapper(t *testing.T) {
	root := t.TempDir()
	runner := filepath.Join(root, "runner with spaces")
	if err := os.MkdirAll(filepath.Join(runner, "bin"), 0o700); err != nil {
		t.Fatal(err)
	}
	// Rewrite only the fixed guest root to keep this executable fixture entirely
	// in t.TempDir(). No host manager, VM or baseline is involved.
	script := strings.ReplaceAll(string(guestScript), "/tmp/bivouac", filepath.Join(root, "bivouac"))
	helper := `#!/bin/sh
case "$3" in
run)
  "$4/bin/Runner.Listener" run &
  listener=$!
  echo "$listener" > "$BIVOUAC_TEST_ROOT/bivouac/listener.pid"
  wait "$listener"
  exit $?
  ;;
hook) echo '[bivouac performance] start: fixture';;
hook-completed)
  echo '[bivouac performance] finish: fixture'
  echo '[bivouac cache] archives: hits=1 misses=1; release proxy: hits=1'
  ;;
*) exit 64;;
esac
`
	listener := `#!/bin/sh
[ "$ACTIONS_RUNNER_INPUT_JITCONFIG" = synthetic-jit ] || exit 9
[ "$BIVOUAC_RUNNER_DIRECTORY" = "$PWD" ] || exit 10
echo 'Listening for Jobs'
"$ACTIONS_RUNNER_HOOK_JOB_STARTED" || exit 11
"$ACTIONS_RUNNER_HOOK_JOB_COMPLETED" || exit 12
exit 7
`
	for path, data := range map[string]string{
		filepath.Join(root, "guest.sh"):                 script,
		filepath.Join(root, "bivouac-helper"):           helper,
		filepath.Join(runner, "bin", "Runner.Listener"): listener,
	} {
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, 0o700); err != nil { // #nosec G302 -- Executable synthetic guest fixtures in t.TempDir().
			t.Fatal(err)
		}
	}
	t.Setenv("BIVOUAC_TEST_ROOT", root)
	t.Setenv("GITHUB_RUN_ID", "123")
	t.Setenv("GITHUB_REPOSITORY", "example/repository")
	t.Setenv("GITHUB_JOB", "macos")
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/bin/sh", filepath.Join(root, "guest.sh"), "start", runner)
	cmd.Stdin = strings.NewReader("synthetic-jit")
	if out, err := cmd.CombinedOutput(); err != nil || string(out) != "started\n" {
		t.Fatal(string(out), err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		exit, err := os.ReadFile(filepath.Join(root, "bivouac", "runner.exit"))
		if err == nil {
			if string(exit) != "7\n" {
				t.Fatal("bootstrap lost listener result", string(exit))
			}
			break
		}
		if time.Now().After(deadline) {
			log, _ := os.ReadFile(filepath.Join(root, "bivouac", "runner.log"))
			t.Fatal("bootstrap never finished:", string(log))
		}
		time.Sleep(10 * time.Millisecond)
	}
	log, err := os.ReadFile(filepath.Join(root, "bivouac", "runner.log"))
	if err != nil || !strings.Contains(string(log), "[bivouac performance] start:") || !strings.Contains(string(log), "[bivouac performance] finish:") || !strings.Contains(string(log), "[bivouac cache]") || strings.Contains(string(log), "synthetic-jit") {
		t.Fatal("hooks missing or private input leaked", err)
	}
	job, err := os.ReadFile(filepath.Join(root, "bivouac", "job"))
	if err != nil || string(job) != "run_id=123\nrepository=example/repository\njob=macos\n" {
		t.Fatal("job identity changed", err)
	}
}

func darwinRunnerTarGz(t *testing.T, listenerScript string, extra ...*tar.Header) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	writeFile := func(name, body string, mode int64) {
		t.Helper()
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: mode, Size: int64(len(body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("bin/Runner.Listener", listenerScript, 0o755)
	writeFile("run.sh", "#!/bin/sh\n", 0o755)
	writeFile("config.sh", "#!/bin/sh\n", 0o755)
	for _, h := range extra {
		if err := tw.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
	}
	if err := errors.Join(tw.Close(), gz.Close()); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

func TestDarwinInstallRunnerAndDiag(t *testing.T) {
	if err := installGuestRunner(t.Context(), "relative/path", strings.NewReader(""), io.Discard); err == nil {
		t.Fatal("accepted relative runner directory")
	}

	listener := "#!/bin/sh\n[ \"$1\" = --version ] || exit 2\n[ \"$(basename \"$PWD\")\" = " + linuxguest.RuntimeDir + " ] || exit 3\necho 2.339.1\n"
	for _, kind := range []string{"ok", "mismatch", "case-collision"} {
		t.Run(kind, func(t *testing.T) {
			var extra []*tar.Header
			want := "2.339.1"
			switch kind {
			case "mismatch":
				want = "2.340.0"
			case "case-collision":
				extra = []*tar.Header{
					{Name: "bin/CaseTest", Typeflag: tar.TypeReg, Mode: 0o644},
					{Name: "bin/casetest", Typeflag: tar.TypeReg, Mode: 0o644},
				}
			}
			data, hash := darwinRunnerTarGz(t, listener, extra...)
			archivePath := filepath.Join(t.TempDir(), "runner.tar.gz")
			if err := os.WriteFile(archivePath, data, 0o600); err != nil {
				t.Fatal(err)
			}
			base := t.TempDir()
			a := runner.Archive{Path: archivePath, SHA256: hash, Size: int64(len(data)), Version: want}
			err := linuxguest.DeliverRunner(a, func(in io.Reader) ([]byte, error) {
				var out bytes.Buffer
				if err := installGuestRunner(t.Context(), base, in, &out); err != nil {
					return nil, err
				}
				return out.Bytes(), nil
			})
			if (err == nil) != (kind == "ok") {
				t.Fatalf("DeliverRunner(%s): %v", kind, err)
			}
			if runner.IsInvalid(err) != (kind != "ok") {
				t.Fatalf("expected invalid=%t, got err=%v", kind != "ok", err)
			}
			if kind != "ok" {
				return
			}
			info, err := os.Stat(filepath.Join(base, linuxguest.RuntimeDir))
			if err != nil || info.Mode().Perm()&0o055 != 0o055 {
				t.Fatalf("runtime dir permissions: %v %v", info, err)
			}
			if _, err := os.Stat(filepath.Join(base, ".bivouac-runner.tar.gz")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("temporary archive remained: %v", err)
			}
		})
	}

	// Verify guest.sh diag-runner reads bivouac-runtime/_diag and refuses a symlinked bivouac-runtime.
	scriptPath := filepath.Join(t.TempDir(), "guest.sh")
	if err := os.WriteFile(scriptPath, guestScript, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(scriptPath, 0o700); err != nil { // #nosec G302 -- Synthetic test script in t.TempDir().
		t.Fatal(err)
	}
	for _, symlink := range []bool{false, true} {
		t.Run(map[bool]string{false: "managed", true: "symlink"}[symlink], func(t *testing.T) {
			base := t.TempDir()
			if err := os.MkdirAll(filepath.Join(base, "_diag"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(base, "_diag", "base.log"), []byte("baseline\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			if symlink {
				decoy := t.TempDir()
				if err := os.MkdirAll(filepath.Join(decoy, "_diag"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(decoy, "_diag", "decoy.log"), []byte("decoy\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(decoy, filepath.Join(base, linuxguest.RuntimeDir)); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := os.MkdirAll(filepath.Join(base, linuxguest.RuntimeDir, "_diag"), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(filepath.Join(base, linuxguest.RuntimeDir, "_diag", "managed.log"), []byte("managed\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), "/bin/sh", scriptPath, "diag-runner", base)
			out, err := cmd.Output()
			if err != nil {
				t.Fatal(err)
			}
			dest := t.TempDir()
			if err := extractDiagnostics(bytes.NewReader(out), dest, newDiagBudget()); err != nil {
				t.Fatal(err)
			}
			wantFile := filepath.Join(dest, "_diag", "managed.log")
			if symlink {
				wantFile = filepath.Join(dest, "_diag", "base.log")
				if _, err := os.Stat(filepath.Join(dest, "_diag", "decoy.log")); !errors.Is(err, os.ErrNotExist) {
					t.Fatal("diag-runner followed symlinked bivouac-runtime")
				}
			}
			if _, err := os.Stat(wantFile); err != nil {
				t.Fatalf("expected %s: %v", wantFile, err)
			}
		})
	}
}

func TestInstallGuestAgentAndCanonicalPlist(t *testing.T) {
	toolPlist, err := os.ReadFile(filepath.Join("..", "..", "..", "tools", "macos", "dev.bivouac.guest-agent.plist"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(toolPlist)) != strings.TrimSpace(GuestAgentPlist) {
		t.Fatal("embedded GuestAgentPlist drifted from tools/macos/dev.bivouac.guest-agent.plist")
	}
	root := t.TempDir()
	srcBin := filepath.Join(root, "bivouac-src")
	if err := os.WriteFile(srcBin, []byte("synthetic-bivouac-bin"), 0o600); err != nil {
		t.Fatal(err)
	}
	destBin := filepath.Join(root, "usr", "local", "bin", "bivouac")
	destPlist := filepath.Join(root, "Library", "LaunchAgents", "dev.bivouac.guest-agent.plist")
	runnerDir := filepath.Join(root, "Users", "admin", "actions-runner")
	var out bytes.Buffer
	if err := applyGuestAgentInstall(guestAgentInstall{
		sourceBinary: srcBin,
		destBinary:   destBin,
		destPlist:    destPlist,
		runnerDir:    runnerDir,
	}, &out); err != nil {
		t.Fatal(err)
	}
	gotBin, err := os.ReadFile(destBin)
	if err != nil || string(gotBin) != "synthetic-bivouac-bin" {
		t.Fatalf("installed binary = %q, %v", gotBin, err)
	}
	if info, err := os.Stat(destBin); err != nil || info.Mode().Perm() != 0o755 {
		t.Fatalf("installed binary mode = %v, %v", info.Mode().Perm(), err)
	}
	gotPlist, err := os.ReadFile(destPlist)
	if err != nil || strings.TrimSpace(string(gotPlist)) != strings.TrimSpace(GuestAgentPlist) {
		t.Fatalf("installed plist mismatch: %v", err)
	}
	if info, err := os.Stat(runnerDir); err != nil || !info.IsDir() || info.Mode().Perm() != 0o755 {
		t.Fatalf("runner dir = %v, %v", info, err)
	}
}
