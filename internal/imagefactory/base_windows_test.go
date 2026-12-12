//go:build windows

package imagefactory

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestBaseFailureIntents(t *testing.T) {
	for _, failure := range []string{"save", "media", "create", "layout", "apply", "boot", "detach", ""} {
		t.Run(failure, func(t *testing.T) {
			r := &record{BuildID: strings.Repeat("a", 32), Workspace: `D:\Images\.builds\aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`, Manifest: Manifest{Media: MediaRecord{Kind: "wim", Image: MediaImage{Index: 6}}}}
			persisted := map[string]bool{}
			var calls []string
			save := func() error {
				if failure == "save" {
					return errors.New("injected persistence failure")
				}
				for k, v := range r.StorageIntents {
					persisted[k] = v
				}
				return nil
			}
			create := func(path string, gb uint32) error {
				if !persisted["base_attach"] || path != filepath.Join(r.Workspace, "base.vhdx") || gb != 127 {
					t.Fatal("unrecorded base create")
				}
				calls = append(calls, "create")
				if failure == "create" {
					return errors.New("injected create failure")
				}
				return nil
			}
			run := func(_ context.Context, script string, input any, output bool) ([]byte, error) {
				data := input.(map[string]string)
				mode := data["mode"]
				calls = append(calls, mode)
				if script != nativeTool+embeddedSignatures+bootHelpers+baseDisk || !output {
					t.Fatal("unexpected operation")
				}
				if !persisted["iso_mount"] {
					t.Fatal("unrecorded ISO mount")
				}
				if mode != "media" {
					for _, name := range []string{"base_attach", "esp_access", "windows_access"} {
						if !persisted[name] {
							t.Fatal("unrecorded native object", name)
						}
					}
				}
				if mode == failure {
					return nil, &HostScriptError{Step: 50}
				}
				switch mode {
				case "media":
					return []byte(`{"volume":"\\\\?\\Volume{11111111-1111-1111-1111-111111111111}\\"}`), nil
				case "layout":
					return []byte(`{"disk_guid":"{11111111-1111-1111-1111-111111111111}","esp_guid":"{22222222-2222-2222-2222-222222222222}","msr_guid":"{33333333-3333-3333-3333-333333333333}","windows_guid":"{44444444-4444-4444-4444-444444444444}"}`), nil
				case "boot":
					if !validGUID(r.Manifest.Media.LoaderGUID) {
						t.Fatal("unrecorded loader identity")
					}
					return []byte(`{"bcdedit_version":"10.0.26300.1","bcd_verified":true,"boot_generation":"pca_2011","boot_issuers":{"fallback":1,"microsoft":1,"source":1,"signature_counts":{"fallback":1,"microsoft":1,"source":1}}}`), nil
				case "apply":
					if !validGUID(r.Manifest.Media.Layout.WindowsGUID) {
						t.Fatal("layout not persisted before apply")
					}
					return []byte(`{"dism_version":"10.0.26300.1"}`), nil
				default:
					return []byte(`{}`), nil
				}
			}
			err := prepareBaseWith(t.Context(), testConfig(), r, save, create, run)
			if (err == nil) != (failure == "") {
				t.Fatal("failure was lost", failure, err)
			}
			if failure == "save" && len(calls) != 0 {
				t.Fatal("native work after failed intent write")
			}
			if failure == "" && !slices.Equal(calls, []string{"media", "create", "layout", "apply", "boot", "detach"}) {
				t.Fatal(calls)
			}
			if failure == "" && (r.Manifest.Media.WinRE != "apply_time_no_recovery_partition_not_registered_by_factory" || r.Manifest.Media.DISMVersion == "" || !numericVersion(r.Manifest.Media.BCDEditVersion) || !validBootGeneration(r.Manifest.Media.BootGeneration, r.Manifest.Media.BootIssuers) || r.Manifest.Media.BootIssuers.Source != 1 || r.Manifest.Media.BootMethod != "scratch_bcdedit_offreg_plain_gpt" || !r.Manifest.Media.BCDVerified) {
				t.Fatal("missing provenance")
			}
			if failure != "" && failure != "save" {
				removed := false
				e := cleanupOwned(nil, func() error { return nil }, func() error {
					return detachOwnedWith(t.Context(), r, func(_ context.Context, script string, input any, output bool) ([]byte, error) {
						if script != detachDisk || output {
							t.Fatal("wrong cleanup helper")
						}
						var intents map[string]bool
						if json.Unmarshal([]byte(input.(map[string]string)["storage_intents"]), &intents) != nil {
							t.Fatal("missing cleanup intents")
						}
						for name := range persisted {
							if !intents[name] {
								t.Fatal("cleanup lost persisted ownership", name)
							}
						}
						return []byte(`{}`), nil
					})
				}, func() error { removed = true; return nil })
				if e != nil || !removed {
					t.Fatal("orchestration failure did not allow owned cleanup", e)
				}
			}
		})
	}
}

func TestImageToolStderrKeepsExitCode(t *testing.T) {
	input, _ := json.Marshal(encodedPowerShell("[Console]::Error.WriteLine('Access is denied.');[Console]::Error.WriteLine('fixture-noise');exit 5"))
	script := "$ErrorActionPreference='Stop'\n" + nativeTool + `
$encoded=[Console]::In.ReadToEnd()|ConvertFrom-Json
$null=Invoke-ImageTool 'powershell.exe' @('-NoProfile','-NonInteractive','-EncodedCommand',$encoded)
[Console]::Out.Write(($script:nativeFailure|ConvertTo-Json -Compress))
`
	err := nativeFailureShape([]byte(runTestPS(t, script, input)))
	if err == nil || err.Error() != "native tool exit=5 (Access is denied.)" {
		t.Fatal("native exit or safe stderr excerpt lost")
	}
}
