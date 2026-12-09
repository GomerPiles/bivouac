package vm

import (
	"errors"
	"strings"
)

// Prepared records that `bivouac vz prepare` produced a macOS baseline from
// Source, an imported baseline, with the CI profile ProfileSHA256 names.
type Prepared struct {
	Source        string   `json:"source"`
	ProfileSHA256 string   `json:"profile_sha256"`
	Keep          []string `json:"keep"`
	// OSBuild is the guest's macOS build when the image was captured.
	OSBuild string `json:"os_build"`
}

// ValidBaselineName reports whether name can be a public baseline name.
func ValidBaselineName(name string) bool {
	if name == "" || len(name) > 100 || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "bivouac-") {
		return false
	}
	return !strings.ContainsFunc(name, func(c rune) bool {
		return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.", c)
	})
}

func (p Prepared) validate(m Manifest) error {
	ok := m.OS == "darwin" && m.Build == nil && ValidBaselineName(p.Source) && validDigest(p.ProfileSHA256) &&
		p.OSBuild != "" && len(p.OSBuild) <= 32 && len(p.Keep) <= 64 &&
		!strings.ContainsFunc(p.OSBuild, func(c rune) bool {
			return !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", c)
		})
	for _, k := range p.Keep {
		ok = ok && k != "" && len(k) <= 64 && !strings.ContainsFunc(k, func(c rune) bool { return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz_", c) })
	}
	if !ok {
		return errors.New("invalid macOS baseline preparation provenance")
	}
	return nil
}
