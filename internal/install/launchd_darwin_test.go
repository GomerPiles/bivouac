package install

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func decodeXMLStrings(t *testing.T, plist []byte) []string {
	t.Helper()
	d := xml.NewDecoder(bytes.NewReader(plist))
	var strs []string
	inString := false
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("plist is not well-formed XML: %v\n%s", err, plist)
		}
		switch v := tok.(type) {
		case xml.StartElement:
			inString = v.Name.Local == "string"
		case xml.EndElement:
			inString = false
		case xml.CharData:
			if inString {
				strs = append(strs, string(v))
			}
		}
	}
	return strs
}

func TestPlistEscapesValues(t *testing.T) {
	binary := `/Applications/A & B <x>/"bivouac"`
	plist, err := renderPlist(Label, binary, "/tmp/logs & <more>", "")
	if err != nil {
		t.Fatal(err)
	}
	strs := decodeXMLStrings(t, plist)
	for _, want := range []string{Label, binary, "/tmp/logs & <more>/launchd.log"} {
		if !slices.Contains(strs, want) {
			t.Fatalf("decoded strings %q lack %q", strs, want)
		}
	}
	if strings.Contains(string(plist), "BIVOUAC_HOME") {
		t.Fatalf("default plist unexpectedly included BIVOUAC_HOME:\n%s", plist)
	}
	if _, err := renderPlist(Label, "/bin/biv\nouac", "/tmp", ""); err == nil {
		t.Fatal("control character accepted in plist value")
	}
}

func TestOtherHomeUsesIsolatedLoginItemLabel(t *testing.T) {
	custom := filepath.Join(t.TempDir(), "isolated home & <1>")
	t.Setenv("BIVOUAC_HOME", custom)
	label, home, err := currentLabel()
	if err != nil {
		t.Fatal(err)
	}
	if label == Label || !strings.HasPrefix(label, Label+".") {
		t.Fatalf("custom label = %q, want distinct %s.<hash>", label, Label)
	}
	if home != custom {
		t.Fatalf("home = %q, want %q", home, custom)
	}
	plist, err := renderPlist(label, "/usr/local/bin/bivouac", "/tmp/logs", home)
	if err != nil {
		t.Fatal(err)
	}
	strs := decodeXMLStrings(t, plist)
	for _, want := range []string{label, home} {
		if !slices.Contains(strs, want) {
			t.Fatalf("decoded strings %q lack %q", strs, want)
		}
	}
	// Installed must check the isolated plist path, never the default label.
	gotPath, loaded, err := Installed(context.Background())
	if err != nil || loaded {
		t.Fatalf("Installed = %q, %v, %v; want unloaded", gotPath, loaded, err)
	}
	if !strings.HasSuffix(gotPath, label+".plist") {
		t.Fatalf("Installed path = %q, want suffix %s.plist", gotPath, label)
	}
}
