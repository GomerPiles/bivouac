package winrunner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/GomerPiles/bivouac/internal/provider"
	"golang.org/x/sys/windows"
)

func TestSandboxActiveDesktopSession(t *testing.T) {
	sessions := []windows.WTS_SESSION_INFO{
		{SessionID: 0, State: windows.WTSActive},
		{SessionID: 1, State: windows.WTSActive},
		{SessionID: 2, State: windows.WTSDisconnected},
	}
	for id := range uint32(4) {
		if sandboxActive(id, sessions) != (id == 1) {
			t.Fatalf("unexpected session verdict for %d", id)
		}
	}
}

func TestSandboxRefusesHostProcess(t *testing.T) {
	if SandboxReady(t.Context(), "") == nil || RunSandbox(t.Context(), nil) == nil || StopSandbox(t.Context()) == nil {
		t.Fatal("accepted an uninstalled process")
	}
	if _, err := SandboxStatus(); err == nil {
		t.Fatal("accepted status outside Sandbox control")
	}
}

func TestSandboxListenerStatus(t *testing.T) {
	base := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(base, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	live := false
	status := func(want provider.RunnerState) provider.RunnerStatus {
		t.Helper()
		s, err := readRunnerStatus(base, func() (listenerIdentity, bool, error) {
			return listenerIdentity{}, live, nil
		})
		if err != nil || s.State != want {
			t.Fatalf("expected %s, got %s (%v)", want, s.State, err)
		}
		return s
	}
	status(provider.RunnerAbsent)
	live = true
	write("runner.log", "")
	status(provider.RunnerStarting)
	write("runner.log", "Listening for Jobs")
	status(provider.RunnerListening)
	data, err := json.Marshal(provider.RunnerJob{RunID: 45})
	if err != nil {
		t.Fatal(err)
	}
	write("job.json", string(data))
	if s := status(provider.RunnerRunning); s.Job == nil || s.Job.RunID != 45 {
		t.Fatal("missing job identity")
	}
	live = false
	write("runner.exit", `{"code":0}`)
	if status(provider.RunnerExited).ExitCode != 0 {
		t.Fatal("wrong success code")
	}
	write("runner.exit", `{"code":1}`)
	if status(provider.RunnerExited).ExitCode != 1 {
		t.Fatal("wrong failure code")
	}
}
