package linuxguest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// sysfsTee stands in for "sudo -n tee <attribute>": it only rewrites files
// that already exist, as sysfs does, and records every call.
type sysfsTee struct {
	calls  [][]string
	refuse bool
}

func (s *sysfsTee) Output(context.Context, string, []string) ([]byte, error) {
	return nil, errors.New("unexpected command")
}
func (s *sysfsTee) OutputLimit(context.Context, string, []string, int) ([]byte, error) {
	return nil, errors.New("unexpected command")
}
func (s *sysfsTee) Input(_ context.Context, binary string, args []string, input []byte) ([]byte, error) {
	s.calls = append(s.calls, append([]string{binary}, args...))
	if s.refuse || binary != "/usr/bin/sudo" || len(args) != 3 || args[0] != "-n" || args[1] != "/usr/bin/tee" {
		return nil, errors.New("refused")
	}
	if _, err := os.Stat(args[2]); err != nil {
		return nil, err
	}
	return input, os.WriteFile(args[2], input, 0o600)
}

func fakeBlockSysfs(t *testing.T, vendor, device string) (string, string) {
	t.Helper()
	root := t.TempDir()
	vda := filepath.Join(root, "block", "vda")
	for dir, files := range map[string]map[string]string{
		filepath.Join(vda, "device"): {"vendor": vendor + "\n", "device": device + "\n"},
		filepath.Join(vda, "queue"):  {"scheduler": "[none] mq-deadline\n", "max_sectors_kb": "4096\n"},
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, value := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	return root, filepath.Join(vda, "queue")
}

func TestTuneCrosvmBlockQueue(t *testing.T) {
	root, queue := fakeBlockSysfs(t, "0x1af4", "0x0002")
	tee := &sysfsTee{}
	if err := tuneCrosvmBlockQueue(context.Background(), root, tee); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]string{"scheduler": "mq-deadline", "max_sectors_kb": "128"} {
		if data, err := os.ReadFile(filepath.Join(queue, name)); err != nil || string(data) != want {
			t.Fatalf("%s = %q, %v", name, data, err)
		}
	}
	want := [][]string{
		{"/usr/bin/sudo", "-n", "/usr/bin/tee", filepath.Join(queue, "scheduler")},
		{"/usr/bin/sudo", "-n", "/usr/bin/tee", filepath.Join(queue, "max_sectors_kb")},
	}
	if !slices.EqualFunc(tee.calls, want, slices.Equal) {
		t.Fatalf("commands = %q", tee.calls)
	}
}

func TestTuneCrosvmBlockQueueRefusals(t *testing.T) {
	for _, ids := range [][2]string{{"0x8086", "0x0002"}, {"0x1af4", "0x0001"}} {
		root, queue := fakeBlockSysfs(t, ids[0], ids[1])
		tee := &sysfsTee{}
		if err := tuneCrosvmBlockQueue(context.Background(), root, tee); err == nil {
			t.Fatal("non-virtio-block root disk accepted", ids)
		}
		if data, _ := os.ReadFile(filepath.Join(queue, "max_sectors_kb")); string(data) != "4096\n" || len(tee.calls) != 0 {
			t.Fatal("refused device was modified")
		}
	}
	if err := tuneCrosvmBlockQueue(context.Background(), t.TempDir(), &sysfsTee{}); err == nil {
		t.Fatal("missing root disk accepted")
	}
	root, _ := fakeBlockSysfs(t, "0x1af4", "0x0002")
	if err := tuneCrosvmBlockQueue(context.Background(), root, &sysfsTee{refuse: true}); err == nil {
		t.Fatal("refused write accepted")
	}
}

func TestTuneCrosvmBlockQueueNeedsExistingAttributes(t *testing.T) {
	root, queue := fakeBlockSysfs(t, "0x1af4", "0x0002")
	if err := os.Remove(filepath.Join(queue, "max_sectors_kb")); err != nil {
		t.Fatal(err)
	}
	tee := &sysfsTee{}
	if err := tuneCrosvmBlockQueue(context.Background(), root, tee); err == nil {
		t.Fatal("missing queue attribute accepted")
	}
	if _, err := os.Stat(filepath.Join(queue, "max_sectors_kb")); !os.IsNotExist(err) || len(tee.calls) != 1 {
		t.Fatal("queue attribute was created or written")
	}
}

func TestTuneCrosvmBlockQueueRequiresReadBack(t *testing.T) {
	root, _ := fakeBlockSysfs(t, "0x1af4", "0x0002")
	ignored := &ignoringTee{}
	if err := tuneCrosvmBlockQueue(context.Background(), root, ignored); err == nil {
		t.Fatal("ignored setting accepted")
	}
}

// ignoringTee accepts writes without changing anything, like a kernel that
// silently rejects a value.
type ignoringTee struct{ sysfsTee }

func (*ignoringTee) Input(context.Context, string, []string, []byte) ([]byte, error) {
	return nil, nil
}

func TestQueueValueSet(t *testing.T) {
	for _, c := range []struct {
		data, want string
		ok         bool
	}{
		{"none [mq-deadline]\n", "mq-deadline", true},
		{"mq-deadline\n", "mq-deadline", true},
		{"[none] mq-deadline\n", "mq-deadline", false},
		{"128\n", "128", true},
		{"1280\n", "128", false},
		{"", "128", false},
		{"write through\n", "write through", true},
		{"write back\n", "write through", false},
	} {
		if got := queueValueSet(c.data, c.want); got != c.ok {
			t.Fatalf("queueValueSet(%q, %q) = %v", c.data, c.want, got)
		}
	}
}
