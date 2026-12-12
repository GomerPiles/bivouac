package main

import (
	"context"
	"errors"
	"os"

	"github.com/GomerPiles/bivouac/internal/guestagent"
	"golang.org/x/sys/windows"
)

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

func guestTaskStreams(command string, args []string) (func(), error) {
	agent := command == "guest-agent" && len(args) == 2 && args[0] == "--user"
	runner := command == "guest" && len(args) == 2 && args[0] == "windows" && args[1] == "detached"
	if !agent && !runner {
		return func() {}, nil
	}
	// Session 0 cannot pass handles to the console user. The payload opens
	// NUL itself for the streams CreateProcessAsUser leaves unset.
	missing := make(map[uint32]windows.Handle, 3)
	for _, stream := range []uint32{windows.STD_INPUT_HANDLE, windows.STD_OUTPUT_HANDLE, windows.STD_ERROR_HANDLE} {
		if handle, _ := windows.GetStdHandle(stream); handle == 0 || handle == windows.InvalidHandle {
			missing[stream] = handle
		}
	}
	if len(missing) == 0 {
		return func() {}, nil
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return nil, errors.New("guest task streams unavailable")
	}
	closeStreams := func() {
		for stream, original := range missing {
			_ = windows.SetStdHandle(stream, original)
		}
		_ = null.Close()
	}
	for stream := range missing {
		if err := windows.SetStdHandle(stream, windows.Handle(null.Fd())); err != nil {
			closeStreams()
			return nil, errors.New("guest task streams unavailable")
		}
	}
	return closeStreams, nil
}
