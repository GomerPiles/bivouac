//go:build windows && amd64

package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/linuxguest"
	"github.com/GomerPiles/bivouac/internal/setup"
)

func TestCloudConfiguration(t *testing.T) {
	b, err := cloudData("public-data")
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Users []struct {
			Name string
			Keys []string `json:"ssh_authorized_keys"`
		}
		Write []struct{ Path, Content string } `json:"write_files"`
	}
	if json.Unmarshal(bytes.TrimPrefix(b, []byte("#cloud-config\n")), &cfg) != nil || len(cfg.Users) != 1 || cfg.Users[0].Name != linuxguest.CloudUser || len(cfg.Users[0].Keys) != 1 || cfg.Users[0].Keys[0] != "public-data" || len(cfg.Write) != 1 || cfg.Write[0].Content != linuxguest.CloudMarker {
		t.Fatal("invalid seed")
	}
	src, err := cloudSource("")
	if err != nil || src != setup.UbuntuImage() {
		t.Fatal("wrong stock choice")
	}
	file := filepath.Join(t.TempDir(), "image.json")
	data, err := json.Marshal(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, data, 0600); err != nil {
		t.Fatal(err)
	}
	if got, err := cloudSource(file); err != nil || got != src {
		t.Fatal("custom image manifest", err)
	}
	if err := os.WriteFile(file, append(data, data...), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := cloudSource(file); err == nil {
		t.Fatal("accepted trailing manifest")
	}
}

func TestCloudSetupFlags(t *testing.T) {
	for _, args := range [][]string{
		{"--linux", "ubuntu", "--ssh-key", "path"},
		{"--linux", "ubuntu", "--linux-user", "runner"},
		{"--linux-cloud", "image.json", "--linux-source", "options.json"},
		{"--linux", "prepared.zip", "--linux-cloud", "image.json"},
		{"--linux-runtime", "runtime", "--linux", "prepared.json"},
		{"--linux", "ubuntu", "--linux-sha256", "invalid"},
		{"--linux", "ubuntu", "--runtime-sha256", "invalid"},
	} {
		w, err := parseWizard(args, noSetupInput{}, io.Discard)
		if err == nil {
			err = w.validate(setup.WindowsGuests{Windows: "sandbox", Linux: true}, false)
		}
		if err == nil {
			t.Fatal("accepted incompatible options", args)
		}
	}
	w, err := parseWizard([]string{"--check-linux", "--non-interactive", "--linux", "ubuntu", "--linux-runtime", "tools", "--runtime-sha256", strings.Repeat("1", 64), "--linux-helper", "helper"}, noSetupInput{}, io.Discard)
	if err != nil || w.validate(setup.WindowsGuests{Windows: "sandbox", Linux: true}, false) != nil {
		t.Fatal("stock Linux requires unrelated flags", err)
	}
	var out strings.Builder
	w, err = parseWizard(nil, strings.NewReader("\n"), &out)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.linuxImage(t.Context(), setupHome(t))
	if !strings.Contains(out.String(), "[ubuntu]") || !strings.Contains(out.String(), "24.04 LTS") {
		t.Fatal("default missing")
	}
}
