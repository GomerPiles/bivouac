//go:build !(windows && amd64) && !(darwin && arm64)

package main

import (
	"context"
	"errors"
	"io"
)

const setupHelp = ""

func setupCmd(context.Context, []string, io.Reader, io.Writer) error {
	return errors.New("setup requires Apple Silicon macOS or Windows x64")
}
