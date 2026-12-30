//go:build windows

package selfupdate

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/GomerPiles/bivouac/internal/state"
	"golang.org/x/sys/windows"
)

func (s Store) retiredReceipt(dst string) string {
	return filepath.Join(s.Dir, fmt.Sprintf("retired-%x.id", sha256.Sum256([]byte(strings.ToLower(dst)))))
}

// NTFS permits a single rename over a mapped image while it has another
// link. Record that link before creating it. The last link cannot be removed
// until the old process exits, so retry under the next updater's store lock.
func (s Store) installStaged(staged, dst, _ string) (string, error) {
	defer func() { _ = os.Remove(staged) }()
	if filepath.Base(dst) != "bivouac.exe" {
		return "", os.Rename(staged, dst)
	}
	receipt := s.retiredReceipt(dst)
	cleanupErr := removeRetired(dst, receipt)
	// Automatic restore can replace an unmapped image while the updater
	// itself still holds the previous one.
	if err := os.Rename(staged, dst); !errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return "", err
	}
	if cleanupErr != nil {
		return "", fmt.Errorf("previous updater image still present: %w", cleanupErr)
	}
	h, id, err := openImage(dst, windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return "", err
	}
	_ = windows.CloseHandle(h)
	if err := state.WriteAtomic(receipt, []byte(id), 0600); err != nil {
		return "", err
	}
	dir := filepath.Dir(dst)
	link := filepath.Join(dir, ".bivouac-prev-"+id)
	if err := os.Link(dst, link); err != nil {
		_ = os.Remove(receipt)
		return "", fmt.Errorf("link running manager for replacement: %w", err)
	}
	root, err := os.OpenRoot(dir)
	if err == nil {
		err = root.Rename(filepath.Base(staged), filepath.Base(dst))
		_ = root.Close()
	}
	if err != nil {
		return "", errors.Join(err, removeRetired(dst, receipt))
	}
	return "", nil
}

func openImage(path string, access uint32) (windows.Handle, string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, "", err
	}
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, "", err
	}
	var info windows.ByHandleFileInformation
	err = windows.GetFileInformationByHandle(h, &info)
	if err == nil && info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		err = errors.New("expected regular manager image")
	}
	if err != nil {
		_ = windows.CloseHandle(h)
		return 0, "", err
	}
	return h, fmt.Sprintf("%08x%08x%08x", info.VolumeSerialNumber, info.FileIndexHigh, info.FileIndexLow), nil
}

func removeRetired(dst, receipt string) error {
	data, err := state.ReadFile(receipt)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	id := string(data)
	if len(id) != 24 || strings.Trim(id, "0123456789abcdef") != "" {
		return errors.New("invalid retired manager identity")
	}
	path := filepath.Join(filepath.Dir(dst), ".bivouac-prev-"+id)
	h, actual, err := openImage(path, windows.DELETE|windows.FILE_READ_ATTRIBUTES)
	if err == nil {
		defer func() { _ = windows.CloseHandle(h) }()
		if actual != id {
			return errors.New("retired manager identity changed")
		}
		remove := byte(1)
		if err := windows.SetFileInformationByHandle(h, windows.FileDispositionInfo, &remove, 1); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Remove(receipt)
}
