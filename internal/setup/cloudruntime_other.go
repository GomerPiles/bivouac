//go:build !windows

package setup

import (
	"io/fs"
	"os"
	"syscall"
)

func reparse(info fs.FileInfo) bool { return info.Mode()&fs.ModeSymlink != 0 }

func singleRuntimeLink(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Nlink == 1
}
