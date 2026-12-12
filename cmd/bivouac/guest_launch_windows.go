package main

import (
	"context"

	"github.com/GomerPiles/bivouac/internal/guestagent"
)

// The payload gets a hidden console of its own (CREATE_NO_WINDOW), so its
// standard handles are that console's, never handles from session 0.
func guestLaunch(ctx context.Context, args []string) error {
	code, err := guestagent.LaunchTask(ctx, args)
	if err != nil {
		return err
	}
	if code != 0 {
		return guestTaskExit(code)
	}
	return nil
}
