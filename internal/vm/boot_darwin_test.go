package vm

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDirectBootRefusesLinkedAndSpecialFiles(t *testing.T) {
	for _, kind := range []string{"symlink", "fifo"} {
		t.Run(kind, func(t *testing.T) {
			dir := t.TempDir()
			boot := *writeBootFiles(t, dir)
			switch kind {
			case "symlink":
				// The link names the pinned bytes; only the path type is wrong.
				other := filepath.Join(t.TempDir(), KernelFile)
				if err := os.Rename(filepath.Join(dir, KernelFile), other); err != nil || os.Symlink(other, filepath.Join(dir, KernelFile)) != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := os.Remove(filepath.Join(dir, InitrdFile)); err != nil || syscall.Mkfifo(filepath.Join(dir, InitrdFile), 0o600) != nil {
					t.Fatal(err)
				}
			}
			if verifyBootFiles(dir, boot) == nil {
				t.Fatal("linked or special direct-boot file accepted")
			}
		})
	}
}
