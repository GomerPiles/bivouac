//go:build !windows

package winsandbox

import (
	"context"
	"errors"
	"os"
)

func freshPrivateDir(path string) error { return os.Mkdir(path, 0o700) }

func Bootstrap(context.Context) error {
	return errors.New("sandbox bootstrap requires Windows")
}
