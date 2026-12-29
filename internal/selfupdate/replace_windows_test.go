//go:build windows

package selfupdate

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestRunningImage(t *testing.T) {
	if os.Getenv("BIVOUAC_TEST_MAPPED_EXE") != "1" {
		t.Skip("child process only")
	}
	fmt.Print("ready")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

func holdImage(t *testing.T, path string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, path, "-test.run=^TestRunningImage$")
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(), "BIVOUAC_TEST_MAPPED_EXE=1")
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = in.Close()
		if err := cmd.Wait(); err != nil {
			t.Error(err)
		}
	})
	var ready [5]byte
	if _, err := io.ReadFull(out, ready[:]); err != nil || string(ready[:]) != "ready" {
		t.Fatal("test image did not start", err)
	}
}

func TestSwapAndRollbackRunningWindowsImages(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	install, stage := t.TempDir(), t.TempDir()
	const name = "bivouac.exe"
	for _, dir := range []string{install, stage} {
		if err := copyFileAtomic(self, filepath.Join(dir, name), 0755); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(install, name)
	s := Store{Dir: t.TempDir()}
	check := func(t *testing.T, swap func() error) string {
		t.Helper()
		h, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		before, err := h.Stat()
		_ = h.Close()
		if err != nil {
			t.Fatal(err)
		}
		holdImage(t, path)
		if err := swap(); err != nil {
			t.Fatal(err)
		}
		after, err := os.Stat(path)
		if err != nil || os.SameFile(before, after) {
			t.Fatal("expected replacement at original path", err)
		}
		links, err := filepath.Glob(filepath.Join(install, ".bivouac-prev-*"))
		if err != nil || len(links) != 1 {
			t.Fatal("expected one retired image", err, len(links))
		}
		retired, err := os.Stat(links[0])
		if err != nil || !os.SameFile(retired, before) {
			t.Fatal("wrong retired image", err)
		}
		return links[0]
	}
	var old, updated string
	t.Run("apply", func(t *testing.T) {
		old = check(t, func() error {
			_, err := s.SwapFiles("v1.0.0", "v2.0.0", stage, install, []string{name})
			return err
		})
	})
	t.Run("rollback", func(t *testing.T) {
		updated = check(t, func() error {
			_, err := s.Rollback()
			return err
		})
		if _, err := os.Stat(old); !os.IsNotExist(err) {
			t.Fatal("apply link survived rollback", err)
		}
	})
	if t.Failed() {
		return
	}
	if err := os.Rename(updated, updated+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(updated, []byte("foreign"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Run("foreign", func(t *testing.T) {
		holdImage(t, path)
		if _, err := s.Rollback(); err == nil {
			t.Fatal("reused foreign link")
		}
		if b, err := os.ReadFile(updated); err != nil || string(b) != "foreign" {
			t.Fatal("foreign file changed", err)
		}
	})
	if err := os.Remove(updated); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(updated+".saved", updated); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Rollback(); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(install); err != nil || len(entries) != 1 {
		t.Fatal("retired image survived retry", entries, err)
	}
}

func TestRetryAfterInterruptedImageLink(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	s := Store{Dir: t.TempDir()}
	dst := filepath.Join(t.TempDir(), "bivouac.exe")
	if err := copyFileAtomic(self, dst, 0755); err != nil {
		t.Fatal(err)
	}
	h, id, err := openImage(dst, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		t.Fatal(err)
	}
	_ = windows.CloseHandle(h)
	if err := os.WriteFile(s.retiredReceipt(dst), []byte(id), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(dst, filepath.Join(filepath.Dir(dst), ".bivouac-prev-"+id)); err != nil {
		t.Fatal(err)
	}
	holdImage(t, dst)
	if _, err := s.replaceFile(self, dst); err != nil {
		t.Fatal(err)
	}
}

func TestLockedCompanionPreservesDestination(t *testing.T) {
	for _, name := range []string{"bivouac-vmhost.exe", "bivouac-linux-amd64"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			dst, src := filepath.Join(dir, name), filepath.Join(t.TempDir(), name)
			if err := os.WriteFile(dst, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(src, []byte("new"), 0600); err != nil {
				t.Fatal(err)
			}
			f, err := os.Open(dst)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = f.Close() }()
			if _, err := (Store{Dir: t.TempDir()}).replaceFile(src, dst); err == nil {
				t.Fatal("replaced a locked companion")
			}
			if data, err := os.ReadFile(dst); err != nil || string(data) != "old" {
				t.Fatal("locked companion changed", err)
			}
			if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
				t.Fatal("replacement left temporary files", entries, err)
			}
		})
	}
}
