package vm

import (
	"errors"
	"strings"
	"time"
)

// Prepared records that `bivouac image build` produced a macOS baseline from
// Source, an imported baseline, with the CI profile ProfileSHA256 names.
type Prepared struct {
	Source        string   `json:"source"`
	ProfileSHA256 string   `json:"profile_sha256"`
	Keep          []string `json:"keep"`
	// OSBuild is the guest's macOS build when the image was captured.
	OSBuild string `json:"os_build"`
	// BuiltAt records when the prepared baseline was captured (UTC).
	BuiltAt time.Time `json:"built_at,omitzero"`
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
	ok := m.OS == "darwin" && m.Build == nil && ValidBaselineName(p.Source) && validProfile(p.ProfileSHA256, p.Keep) &&
		p.OSBuild != "" && len(p.OSBuild) <= 32 &&
		!strings.ContainsFunc(p.OSBuild, func(c rune) bool {
			return !strings.ContainsRune("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", c)
		})
	if !ok {
		return errors.New("invalid macOS baseline preparation provenance")
	}
	return nil
}

// validProfile checks an image profile digest and its kept group names.
func validProfile(digest string, keep []string) bool {
	ok := validDigest(digest) && len(keep) <= 64
	for _, k := range keep {
		ok = ok && k != "" && len(k) <= 64 && !strings.ContainsFunc(k, func(c rune) bool { return !strings.ContainsRune("abcdefghijklmnopqrstuvwxyz_", c) })
	}
	return ok
}
