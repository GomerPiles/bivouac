//go:build !windows

package wsb

func elevated() bool { return false }
