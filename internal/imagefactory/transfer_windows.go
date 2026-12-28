package imagefactory

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/GomerPiles/bivouac/internal/guestagent"
	"github.com/GomerPiles/bivouac/internal/winhost"
	"golang.org/x/sys/windows"
)

// InspectPrepared checks protected source metadata without copying the
// disk. ImportPrepared verifies the disk contents during publication.
func InspectPrepared(source string) (Manifest, error) {
	m, f, err := openPrepared(source)
	if err != nil {
		return Manifest{}, err
	}
	return m, f.Close()
}

// The manifest authenticates no publisher, so it needs the same ACL as
// the disk. Never open the output path recorded on the source machine.
func openPrepared(source string) (Manifest, *os.File, error) {
	if !localPath(source) {
		return Manifest{}, nil, errors.New("use an absolute local factory image directory")
	}
	disk, manifest := filepath.Join(source, "disk.vhdx"), filepath.Join(source, "manifest.json")
	for _, p := range []string{source, manifest, disk} {
		if err := winhost.CheckProtected(p); err != nil {
			return Manifest{}, nil, err
		}
	}
	f, err := openReadOnlyPinned(manifest)
	if err != nil {
		return Manifest{}, nil, err
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
		_ = f.Close()
		return Manifest{}, nil, errors.New("invalid factory manifest file")
	}
	m, err := transferManifest(f)
	if err != nil {
		_ = f.Close()
		return Manifest{}, nil, err
	}
	size, err := diskSize(disk)
	if err != nil || m.Size <= 0 || size != uint64(m.Size) {
		_ = f.Close()
		return Manifest{}, nil, errors.New("factory disk size differs from manifest")
	}
	return m, f, nil
}

// ImportPrepared relocates an administrator-staged factory output.
func ImportPrepared(ctx context.Context, source, images string) (string, error) {
	if err := winhost.CheckProtected(images); err != nil {
		return "", err
	}
	m, f, err := openPrepared(source)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	disk := filepath.Join(source, "disk.vhdx")
	if _, err = admitSpace(images, "publication", uint64(m.Size), 0, true); err != nil { // #nosec G115 -- openPrepared requires a positive bounded disk size.
		return "", err
	}
	final := filepath.Join(images, m.BuildID)
	if _, err = os.Lstat(final); !errors.Is(err, os.ErrNotExist) {
		return "", errors.New("image destination already exists or is inaccessible")
	}
	stage, err := os.MkdirTemp(images, ".import-")
	if err != nil {
		return "", err
	}
	// Only this private directory and the files we create in it are ours.
	copied := filepath.Join(stage, "disk.vhdx")
	receipt := filepath.Join(stage, "manifest.json")
	defer func() {
		if stage != "" {
			_ = os.Remove(receipt)
			_ = os.Remove(copied)
			_ = os.Remove(stage)
		}
	}()
	if err = protect(stage, stage, false); err != nil {
		return "", err
	}
	if err = winhost.CheckProtected(stage); err != nil {
		return "", err
	}
	if _, _, err = copyPinned(ctx, disk, copied, m.SHA256, m.Size); err != nil {
		return "", err
	}
	if err = verifyStandalone(copied); err != nil {
		return "", err
	}
	if err = protect(stage, copied, true); err != nil {
		return "", err
	}
	m.Output = filepath.Join(final, "disk.vhdx")
	if err = publishManifest(receipt, m); err != nil {
		return "", err
	}
	from, err := windows.UTF16PtrFromString(stage)
	if err != nil {
		return "", err
	}
	to, err := windows.UTF16PtrFromString(final)
	if err != nil {
		return "", err
	}
	if err = windows.MoveFileEx(from, to, windows.MOVEFILE_WRITE_THROUGH); err != nil {
		return "", err
	}
	stage = ""
	return m.Output, nil
}

func transferManifest(r io.Reader) (Manifest, error) {
	var m Manifest
	d := json.NewDecoder(io.LimitReader(r, 65537))
	d.DisallowUnknownFields()
	if d.Decode(&m) != nil || d.Decode(new(any)) != io.EOF {
		return Manifest{}, errors.New("invalid factory manifest")
	}
	name, err := GuestName(m.BuildID)
	if err != nil || m.GuestName != name || !guestagent.ValidWindowsUser(m.GuestUser) || !localPath(m.Output) || !strings.EqualFold(filepath.Base(m.Output), "disk.vhdx") || filepath.Base(filepath.Dir(m.Output)) != m.BuildID || m.Size <= 0 || m.Size > 256<<30 || !pin(m.SHA256) {
		return Manifest{}, errors.New("invalid factory image identity")
	}
	if m.WindowsContract != guestagent.WindowsContract || !m.tasksValid() || !validRunnerVersion(m.RunnerVersion) || !m.SSHServerAbsent || !pin(m.AgentSHA256) {
		return Manifest{}, errors.New("incompatible Windows runner image")
	}
	return m, nil
}
