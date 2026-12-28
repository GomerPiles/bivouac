//go:build !windows && !darwin

package setup

func Preflight() []Check {
	return []Check{{Name: "Host", Detail: "setup requires Windows x64 or Apple Silicon macOS", Blocked: true}}
}
