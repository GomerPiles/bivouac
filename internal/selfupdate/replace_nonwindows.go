//go:build !windows

package selfupdate

import (
	"os"
	"path/filepath"
)

func (Store) installStaged(staged, dst, token string) (string, error) {
	if err := os.Rename(staged, dst); err == nil {
		return "", nil
	}
	aside := filepath.Join(filepath.Dir(dst), ".bivouac-prev-"+token)
	if err := os.Rename(dst, aside); err != nil {
		_ = os.Remove(staged)
		return "", err
	}
	if err := os.Rename(staged, dst); err != nil {
		_ = os.Rename(aside, dst)
		_ = os.Remove(staged)
		return "", err
	}
	return aside, nil
}
