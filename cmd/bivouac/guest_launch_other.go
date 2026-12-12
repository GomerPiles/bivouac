//go:build !windows

package main

import "context"

func guestLaunch(context.Context, []string) error { return errUsage }
