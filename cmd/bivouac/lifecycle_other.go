//go:build !windows

package main

import "context"

const lifecycleHelp = ""

func (env) lifecycle(context.Context, string, []string) error { return errUsage }
