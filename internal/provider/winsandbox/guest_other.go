//go:build !windows

package winsandbox

import (
	"context"
	"errors"
)

func Guest(context.Context, []string) (uint32, error) {
	return 0, errors.New("sandbox requires Windows")
}
