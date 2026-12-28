package imagefactory

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/guestagent"
)

func TestTransferManifest(t *testing.T) {
	id := strings.Repeat("1", 32)
	name, err := GuestName(id)
	if err != nil {
		t.Fatal(err)
	}
	task := guestagent.TaskFacts{TaskSystem: true, TaskHighest: true, TaskAction: true, TaskPriority: 4, TaskPolicy: true, TaskSecurity: true}
	m := Manifest{BuildID: id, GuestName: name, GuestUser: "ciuser", AgentTask: task, RunnerTask: task, AutologonAccountMatches: true, WindowsContract: guestagent.WindowsContract, Output: filepath.Join("D:\\Images", id, "disk.vhdx"), RunnerVersion: "2.321.0", SSHServerAbsent: true, Size: 1024, SHA256: strings.Repeat("a", 64), AgentSHA256: strings.Repeat("b", 64)}
	read := func(value Manifest) error {
		b, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		_, err = transferManifest(bytes.NewReader(b))
		return err
	}
	if err = read(m); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Manifest){
		func(m *Manifest) { m.WindowsContract++ },
		func(m *Manifest) { m.SHA256 = "" },
		func(m *Manifest) { m.Size = -1 },
		func(m *Manifest) { m.GuestName = "other" },
		func(m *Manifest) { m.GuestUser = "CIUser" },
		func(m *Manifest) { m.GuestUser = "ci_user" },
		func(m *Manifest) { m.GuestUser = "-ci" },
		func(m *Manifest) { m.GuestUser = strings.Repeat("a", 21) },
		func(m *Manifest) { m.RunnerTask.TaskSystem = false },
		func(m *Manifest) { m.SSHServerAbsent = false },
		func(m *Manifest) { m.Output = "D:\\wrong\\disk.vhdx" },
	} {
		bad := m
		change(&bad)
		if read(bad) == nil {
			t.Fatal("incompatible transfer accepted")
		}
	}
}
