package imagefactory

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
)

func TestConfigTools(t *testing.T) {
	for _, tc := range []struct {
		name  string
		tools []string
		valid bool
	}{
		{"omitted", nil, true},
		{"empty", []string{}, true},
		{"valid", []string{"vs-buildtools", "git", "powershell", "zstd"}, true},
		{"unknown", []string{"unknown"}, false},
		{"duplicate", []string{"git", "git"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testConfig()
			c.TimeoutSeconds = 0
			c.Tools = tc.tools
			data, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			if tc.name == "empty" {
				data = append([]byte(`{"tools":[],`), data[1:]...)
			}
			got, err := DecodeConfig(bytes.NewReader(data))
			if (err == nil) != tc.valid || (tc.valid && !slices.Equal(got.Tools, tc.tools)) {
				t.Fatalf("decode tools: %v", err)
			}
			if !tc.valid {
				return
			}
			var order []string
			for _, tool := range selectedTools(got.Tools) {
				order = append(order, tool.Name)
			}
			if len(tc.tools) == 0 {
				if len(order) != 0 || got.TimeoutSeconds != 1800 {
					t.Fatal("empty tools changed factory defaults")
				}
			} else if !slices.Equal(order, []string{"zstd", "git", "powershell", "vs-buildtools"}) || got.TimeoutSeconds != 4020 {
				t.Fatal("wrong tool order or timeout")
			}
		})
	}
}

func TestToolCatalog(t *testing.T) {
	catalog := toolCatalog()
	if len(catalog) != 4 {
		t.Fatal("wrong catalog size")
	}
	for _, tool := range catalog {
		t.Run(tool.Name, func(t *testing.T) {
			if !pin(tool.PayloadSHA256) || !validToolPayloadURL(tool.URL) || tool.MaxBytes <= 0 || tool.DiskGB == 0 || tool.License == "" || tool.Version == "" {
				t.Fatal("incomplete pinned tool provenance")
			}
			if (tool.Kind == "zip") != (tool.Signer == "") || len(tool.InstallArgs) == 0 || tool.InstallSeconds <= 0 ||
				tool.VerifyFile == "" || tool.VerifyVersion == "" || len(tool.VerifyArgs) == 0 {
				t.Fatal("incomplete install or verification plan")
			}
			want := []int{0, 3010}
			if tool.Kind == "zip" {
				want = []int{0}
			}
			if !slices.Equal(tool.ExitCodes, want) {
				t.Fatal("unexpected accepted exit codes")
			}
		})
	}
}
