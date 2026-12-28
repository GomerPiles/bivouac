//go:build !windows

package wsb

import "context"

func WatchWindow(context.Context, string, string) func() { return func() {} }
