//go:build !windows

package setup

func Preflight() []Check {
	return []Check{{Name: "Host", Detail: "Windows required", Blocked: true}}
}
