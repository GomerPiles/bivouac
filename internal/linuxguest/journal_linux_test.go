package linuxguest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// relinquish stands in for sudo: "journalctl --relinquish-var" creates the
// runtime journal under root unless told not to, and "test -s" checks it.
type relinquish struct {
	root   string
	calls  [][]string
	refuse bool
	absent bool
}

func (r *relinquish) Output(_ context.Context, binary string, args []string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{binary}, args...))
	switch {
	case binary != "/usr/bin/sudo" || len(args) < 2 || args[0] != "-n":
		return nil, errors.New("unexpected command")
	case slices.Equal(args[1:], []string{"/usr/bin/journalctl", "--relinquish-var"}):
		if r.refuse {
			return nil, errors.New("refused")
		}
		if r.absent {
			return nil, nil
		}
		dir := filepath.Join(r.root, "run", "log", "journal", testMachineID)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
		return nil, os.WriteFile(filepath.Join(dir, "system.journal"), []byte{1}, 0o600)
	case len(args) == 4 && args[1] == "/usr/bin/test" && args[2] == "-s":
		info, err := os.Stat(args[3])
		if err != nil || info.Size() == 0 {
			return nil, errors.New("exit status 1")
		}
		return nil, nil
	}
	return nil, errors.New("unexpected command")
}
func (r *relinquish) OutputLimit(context.Context, string, []string, int) ([]byte, error) {
	return nil, errors.New("unexpected command")
}
func (r *relinquish) Input(context.Context, string, []string, []byte) ([]byte, error) {
	return nil, errors.New("unexpected command")
}

const testMachineID = "0123456789abcdef0123456789abcdef"

func journalRoot(t *testing.T, machineID string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "machine-id"), []byte(machineID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestVolatileJournal(t *testing.T) {
	root := journalRoot(t, testMachineID)
	commands := &relinquish{root: root}
	if err := volatileJournal(context.Background(), root, commands); err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{"/usr/bin/sudo", "-n", "/usr/bin/journalctl", "--relinquish-var"},
		{"/usr/bin/sudo", "-n", "/usr/bin/test", "-s", filepath.Join(root, "run", "log", "journal", testMachineID, "system.journal")},
	}
	if !slices.EqualFunc(commands.calls, want, slices.Equal) {
		t.Fatalf("commands = %q", commands.calls)
	}
}

func TestVolatileJournalRefusals(t *testing.T) {
	for name, c := range map[string]struct {
		machineID string
		commands  relinquish
	}{
		"refused":       {testMachineID, relinquish{refuse: true}},
		"not moved":     {testMachineID, relinquish{absent: true}},
		"empty id":      {"", relinquish{}},
		"traversing id": {"../../../../etc/passwd-0123456789", relinquish{}},
	} {
		root := journalRoot(t, c.machineID)
		commands := c.commands
		commands.root = root
		if err := volatileJournal(context.Background(), root, &commands); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}
