package linuxguest

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/command"
	"github.com/GomerPiles/bivouac/internal/runner"
)

const (
	RunnerCapability = "install-runner"
	RunnerBase       = "/opt/actions-runner"
	RuntimeDir       = "bivouac-runtime"
	ManagedRunnerDir = RunnerBase + "/" + RuntimeDir
)

func validRuntime(a runner.Archive) bool {
	return runner.ValidVersion(a.Version) && digest(a.SHA256) && a.Size > 0 && a.Size <= provisionArchiveLimit
}

// DeliverRunner streams the same header and tarball over SSH or the VZ agent.
// The guest receives no host paths. Archive failures back off longer than transport failures.
func DeliverRunner(a runner.Archive, send func(io.Reader) ([]byte, error)) error {
	if !validRuntime(a) {
		return runner.Invalid(errors.New("invalid runner archive metadata"))
	}
	fi, err := os.Lstat(a.Path)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() != a.Size {
		return runner.Invalid(errors.New("runner archive size or type differs"))
	}
	source, err := os.Open(a.Path)
	if err != nil {
		return runner.Invalid(errors.New("runner archive unavailable"))
	}
	defer func() { _ = source.Close() }()
	if info, err := source.Stat(); err != nil || !os.SameFile(fi, info) || verifyRunnerDigest(source, a.SHA256) != nil {
		return runner.Invalid(errors.New("runner archive identity or digest differs"))
	}
	header, err := json.Marshal(a)
	if err != nil {
		return err
	}
	reply, err := send(io.MultiReader(bytes.NewReader(append(header, '\n')), io.LimitReader(source, a.Size)))
	if err != nil {
		return err
	}
	switch string(reply) {
	case "invalid":
		return runner.Invalid(errors.New("guest refused the runner archive or listener version"))
	case a.Version:
		return nil
	default:
		return errors.New("guest did not confirm the selected runner version")
	}
}

// InstallRunner runs unprivileged before JIT, only on a fresh disposable clone.
// Leave the baseline files untouched. A partial install cannot be reused.
func InstallRunner(ctx context.Context, base string, in io.Reader, out io.Writer) error {
	version, err := installRunner(ctx, base, in, probeListener)
	if runner.IsInvalid(err) {
		version = "invalid"
	} else if err != nil {
		return err
	}
	_, err = io.WriteString(out, version)
	return err
}

func probeListener(ctx context.Context, dir string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	output, err := (command.Native{}).OutputInDir(ctx, dir, filepath.Join(dir, "bin", "Runner.Listener"), []string{"--version"}, 128)
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	return strings.TrimSpace(string(output)), err
}

func installRunner(ctx context.Context, base string, in io.Reader, probe func(context.Context, string) (string, error)) (string, error) {
	input := bufio.NewReaderSize(in, 512)
	header, err := input.ReadSlice('\n')
	var a runner.Archive
	if err != nil || json.Unmarshal(header, &a) != nil || !validRuntime(a) {
		return "", errors.New("invalid runner delivery header")
	}
	if info, err := os.Lstat(base); err != nil || !info.IsDir() {
		return "", errors.New("runner directory unavailable")
	}
	root, err := os.OpenRoot(base)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	for _, name := range []string{".runner", ".credentials", ".credentials_rsaparams"} {
		if _, err := root.Lstat(name); !errors.Is(err, os.ErrNotExist) {
			return "", errors.New("configured runner in baseline")
		}
	}
	if err := root.Mkdir(RuntimeDir, 0755); err != nil {
		return "", err
	}
	dir, err := root.OpenRoot(RuntimeDir)
	if err != nil {
		return "", err
	}
	defer func() { _ = dir.Close() }()
	const temp = ".bivouac-runner.tar.gz"
	f, err := root.OpenFile(temp, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close(); _ = root.Remove(temp) }()
	h := sha256.New()
	if n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(input, a.Size+1)); err != nil || n != a.Size {
		return "", errors.New("incomplete runner delivery")
	}
	if hex.EncodeToString(h.Sum(nil)) != a.SHA256 {
		return "", runner.Invalid(errors.New("runner archive SHA-256 differs"))
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", err
	}
	entries, err := planVerifiedArchiveFor(f, false, runtime.GOOS == "darwin")
	if err != nil {
		return "", runner.Invalid(err)
	}
	if err := extractRunnerArchive(dir, f, entries); err != nil {
		return "", err
	}
	version, err := probe(ctx, filepath.Join(base, RuntimeDir))
	if ctx.Err() != nil {
		return "", ctx.Err()
	}
	if err != nil {
		return "", err
	}
	if version != a.Version {
		return "", runner.Invalid(errors.New("runner listener failed its version check"))
	}
	return version, nil
}
