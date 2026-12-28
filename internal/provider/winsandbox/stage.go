package winsandbox

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/GomerPiles/bivouac/internal/runner"
	"github.com/GomerPiles/bivouac/internal/winrunner"
)

const (
	inputCLI = inputDir + `\bivouac.exe`
	maxCLI   = 256 << 20
	maxZIP   = 512 << 20
)

func bootstrapCommand() []string {
	return []string{inputCLI, "guest", "sandbox", "bootstrap"}
}

// CheckArchive verifies the host's pinned runner without launching a guest.
func CheckArchive(archive, pin string) error {
	return winrunner.VerifyArchive(archive, pin)
}

func copyAsset(root *os.Root, name, source string, limit int64) error {
	in, err := os.Open(source)
	if err != nil {
		return errors.New("sandbox input unavailable")
	}
	defer func() { _ = in.Close() }()
	info, err := in.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() < 1 || info.Size() > limit {
		return errors.New("invalid sandbox input size or type")
	}
	out, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("create sandbox input")
	}
	n, err := io.Copy(out, io.LimitReader(in, limit+1))
	if closeErr := out.Close(); err != nil || closeErr != nil || n != info.Size() {
		return errors.New("copy sandbox input")
	}
	return nil
}

func stage(dir, exe string, archive runner.Archive) (err error) {
	pin := archive.SHA256
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || len(pin) != 64 || strings.Trim(pin, "0123456789abcdefABCDEF") != "" {
		return errors.New("invalid sandbox input directory or runner pin")
	}
	if err = freshPrivateDir(dir); err != nil {
		return errors.New("create private sandbox input directory")
	}
	defer func() {
		if err != nil {
			err = errors.Join(err, unstage(dir))
		}
	}()
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errors.New("open sandbox input directory")
	}
	defer func() { _ = root.Close() }()
	if err = copyAsset(root, "bivouac.exe", exe, maxCLI); err != nil {
		return err
	}
	if err = copyAsset(root, "runner.zip", archive.Path, maxZIP); err != nil {
		return err
	}
	// Verify the exact copy to be shared, not a source that may have changed.
	if archive.Size != 0 {
		info, err := root.Stat("runner.zip")
		if err != nil || info.Size() != archive.Size {
			return runner.Invalid(errors.New("unexpected Sandbox runner archive size"))
		}
	}
	if err = CheckArchive(filepath.Join(dir, "runner.zip"), pin); err != nil {
		return runner.Invalid(err)
	}
	if err = root.WriteFile("runner.version", []byte(archive.Version), 0o600); err != nil {
		return err
	}
	return root.WriteFile("runner.sha256", []byte(pin), 0o600)
}

// The caller has proved the recorded sandbox is gone. Never recursively
// remove a directory that a guest could have retained a mapping to.
func unstage(dir string) error {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == filepath.Dir(dir) {
		return errors.New("invalid sandbox staging path")
	}
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil || !info.IsDir() {
		return errors.New("sandbox staging path is not a plain directory")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	if err := errors.Join(removeStageFiles(root), root.Close()); err != nil {
		return err
	}
	return os.Remove(dir)
}

func removeStageFiles(root *os.Root) error {
	for _, name := range []string{"delivery.ready", "delivery.bin", "runner.version", "runner.sha256", "runner.zip", "bivouac.exe"} {
		entry, err := root.Lstat(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !entry.Mode().IsRegular() {
			return errors.New("unexpected sandbox staging entry")
		}
		if err = root.Remove(name); err != nil {
			return err
		}
	}
	return nil
}

// The guest first copies into protected local storage so the archive
// verified here is also the one the extractor opens.
func prepareRunner(ctx context.Context, input, install, dir string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	file, err := os.Open(filepath.Join(input, "runner.sha256"))
	if err != nil {
		return errors.New("missing sandbox runner pin")
	}
	pin, err := io.ReadAll(io.LimitReader(file, 65))
	if closeErr := file.Close(); err != nil || closeErr != nil || len(pin) != 64 {
		return errors.New("missing sandbox runner pin")
	}
	if err := freshPrivateDir(install); err != nil {
		return errors.New("sandbox installation requires a fresh directory")
	}
	root, err := os.OpenRoot(install)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := copyAsset(root, "bivouac.exe", filepath.Join(input, "bivouac.exe"), maxCLI); err != nil {
		return err
	}
	if err := copyAsset(root, "runner.zip", filepath.Join(input, "runner.zip"), maxZIP); err != nil {
		return err
	}
	archive := filepath.Join(install, "runner.zip")
	if err := CheckArchive(archive, string(pin)); err != nil {
		return runner.Invalid(err)
	}
	if err := winrunner.ExtractRunner(ctx, archive, dir); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return runner.Invalid(err)
	}
	if err := root.Remove("runner.zip"); err != nil {
		return err
	}
	listener, err := os.Lstat(filepath.Join(dir, "bin", "Runner.Listener.exe"))
	if err != nil || !listener.Mode().IsRegular() || listener.Size() == 0 {
		return runner.Invalid(errors.New("sandbox runner package lacks the official listener"))
	}
	for _, name := range []string{".runner", ".credentials", ".credentials_rsaparams"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			return runner.Invalid(errors.New("sandbox requires an unconfigured runner"))
		}
	}
	return nil
}
