//go:build !windows

package setup

import (
	"context"
	"errors"
)

func Repair(context.Context, bool) (bool, error) {
	return false, errors.New("prerequisite repair requires Windows")
}
