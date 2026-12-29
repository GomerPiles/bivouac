package hcs

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// ValidateGPUInterface accepts an omitted pin or an opaque Hyper-V interface name.
func ValidateGPUInterface(name string) error {
	if len(name) > 4096 || !utf8.ValidString(name) || strings.TrimSpace(name) != name || strings.IndexFunc(name, unicode.IsControl) >= 0 || len(utf16.Encode([]rune(name))) > 1024 {
		return errors.New("invalid gpu_interface")
	}
	return nil
}
