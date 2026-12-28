//go:build !windows

package wsb

import "os/exec"

func elevated() bool             { return false }
func aliasPath() (string, error) { return "", ErrUnavailable }
func hideWindow(*exec.Cmd)       {}
