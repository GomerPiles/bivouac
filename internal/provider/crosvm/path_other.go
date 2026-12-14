//go:build !windows

package crosvm

import (
	"os"
	"path/filepath"
)

// resolvePath returns the path of an existing file with symlinks resolved.
func resolvePath(path string) (string, error) {
	return filepath.EvalSymlinks(path)
}

// makeSparse is a no-op: extending a file leaves a hole on Unix file systems.
func makeSparse(*os.File) error { return nil }
