//go:build !windows || !amd64

package main

import (
	"context"
	"errors"
	"io"
)

func setupCmd(context.Context, []string, io.Reader, io.Writer) error {
	return errors.New("setup requires Windows x64")
}
