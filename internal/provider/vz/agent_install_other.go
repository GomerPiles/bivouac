//go:build !darwin

package vz

import (
	"context"
	"errors"
	"io"
)

// InstallGuestAgent is only supported inside macOS guests.
func InstallGuestAgent(context.Context, string, io.Writer) error {
	return errors.New("guest agent installation requires macOS")
}
