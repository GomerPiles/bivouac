package pins

import (
	"bytes"
	"strings"
	"testing"
)

func TestCurrentValidAndRoundTrips(t *testing.T) {
	m := Current()
	if err := m.Validate(); err != nil {
		t.Fatalf("embedded pins invalid: %v", err)
	}
	out, err := m.Marshal()
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	got, err := Decode(bytes.NewReader(out))
	if err != nil {
		t.Fatalf("decode round-trip: %v", err)
	}
	if got != m {
		t.Fatalf("round-trip mismatch:\ngot:  %+v\nwant: %+v", got, m)
	}
}

func TestValidateRejectsBadPins(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*Manifest)
	}{
		{"bad arm64 release", func(m *Manifest) { m.UbuntuNobleARM64.Release = "latest" }},
		{"bad arm64 sha", func(m *Manifest) { m.UbuntuNobleARM64.SHA256 = "DEAD" }},
		{"bad amd64 kernel sha", func(m *Manifest) { m.UbuntuNobleAMD64.KernelSHA256 = "" }},
		{"bad runner version", func(m *Manifest) { m.ActionsRunner.WinX64.Version = "v2.339.1" }},
		{"non-https tool url", func(m *Manifest) { m.WindowsTools.Zstd.URL = "http://example.com/zstd.zip" }},
		{"tool url query", func(m *Manifest) { m.WindowsTools.Git.URL += "?token=x" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := Current()
			tc.mutate(&m)
			if err := m.Validate(); err == nil {
				t.Fatal("expected validation failure")
			}
		})
	}
}

func TestDecodeRejectsUnknownField(t *testing.T) {
	data := strings.Replace(string(rawPins), "{", `{"unexpected": true,`, 1)
	if _, err := Decode(strings.NewReader(data)); err == nil {
		t.Fatal("expected unknown field error")
	}
}
