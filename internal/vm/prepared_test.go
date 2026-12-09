package vm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPreparedProvenanceValidation(t *testing.T) {
	m := testManifest()
	m.Prepared = &Prepared{Source: "ci-macos", ProfileSHA256: strings.Repeat("a", 64), Keep: []string{"spotlight"}, OSBuild: "26A434"}
	dir := t.TempDir()
	if err := WriteManifest(dir, m); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseManifest(data)
	if err != nil || got.Prepared.Source != "ci-macos" {
		t.Fatalf("round trip: %+v %v", got.Prepared, err)
	}
	for name, mutate := range map[string]func(*Manifest){
		"linux":     func(m *Manifest) { m.OS, m.MacOS = "linux", nil },
		"source":    func(m *Manifest) { m.Prepared.Source = "bivouac-macos-x" },
		"digest":    func(m *Manifest) { m.Prepared.ProfileSHA256 = "abc" },
		"build":     func(m *Manifest) { m.Prepared.OSBuild = "26A434\n" },
		"no build":  func(m *Manifest) { m.Prepared.OSBuild = "" },
		"keep":      func(m *Manifest) { m.Prepared.Keep = []string{"Siri"} },
		"recipe":    func(m *Manifest) { m.Build = &Build{} },
		"empty src": func(m *Manifest) { m.Prepared.Source = "" },
	} {
		c := m
		p := *m.Prepared
		c.Prepared = &p
		mutate(&c)
		if c.validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestValidBaselineName(t *testing.T) {
	for _, ok := range []string{"ci-macos", "ci_macos.v2", "A1"} {
		if !ValidBaselineName(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", ".hidden", "bivouac-macos-1", "a/b", "a b", strings.Repeat("a", 101)} {
		if ValidBaselineName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}
