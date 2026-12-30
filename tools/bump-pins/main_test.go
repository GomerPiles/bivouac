package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/pins"
)

func testHex(ch byte) string { return strings.Repeat(string(ch), 64) }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResp(v any) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(b))}
}

func textResp(s string) *http.Response {
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(s))}
}

type fakeFeedOpts struct {
	tamperZstdDigest bool
	pwshReleases     []githubRelease
	padUbuntuStream  int
}

func fakeUpdater(opts fakeFeedOpts) updater {
	pwsh := opts.pwshReleases
	if pwsh == nil {
		pwsh = []githubRelease{
			// Newer stable line without MSI should be skipped with a warning.
			{
				Tag: "v7.7.1",
				Assets: []githubAsset{
					{Name: "PowerShell-7.7.1-win-x64.zip", State: "uploaded", Digest: "sha256:" + testHex('9'), Size: 100000000, URL: "https://github.com/PowerShell/PowerShell/releases/download/v7.7.1/PowerShell-7.7.1-win-x64.zip"},
				},
			},
			// Older 7.4 LTS listed BEFORE 7.6.11: selector must pick highest numeric version (7.6.11), not first match.
			{
				Tag: "v7.4.17",
				Assets: []githubAsset{
					{Name: "PowerShell-7.4.17-win-x64.msi", State: "uploaded", Digest: "sha256:" + testHex('8'), Size: 105000000, URL: "https://github.com/PowerShell/PowerShell/releases/download/v7.4.17/PowerShell-7.4.17-win-x64.msi"},
				},
			},
			{
				Tag: "v7.6.11",
				Assets: []githubAsset{
					{Name: "PowerShell-7.6.11-win-x64.msi", State: "uploaded", Digest: "sha256:" + testHex('6'), Size: 110000000, URL: "https://github.com/PowerShell/PowerShell/releases/download/v7.6.11/PowerShell-7.6.11-win-x64.msi"},
				},
			},
		}
	}
	transport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch r.URL.Host + r.URL.Path {
		case "api.github.com/repos/actions/runner/releases/latest":
			return jsonResp(githubRelease{
				Tag: "v2.340.0",
				Assets: []githubAsset{
					{Name: "actions-runner-linux-arm64-2.340.0.tar.gz", State: "uploaded", Digest: "sha256:" + testHex('1'), Size: 141000000, URL: "https://github.com/actions/runner/releases/download/v2.340.0/actions-runner-linux-arm64-2.340.0.tar.gz"},
					{Name: "actions-runner-linux-x64-2.340.0.tar.gz", State: "uploaded", Digest: "sha256:" + testHex('2'), Size: 146000000, URL: "https://github.com/actions/runner/releases/download/v2.340.0/actions-runner-linux-x64-2.340.0.tar.gz"},
					{Name: "actions-runner-win-x64-2.340.0.zip", State: "uploaded", Digest: "sha256:" + testHex('3'), Size: 75000000, URL: "https://github.com/actions/runner/releases/download/v2.340.0/actions-runner-win-x64-2.340.0.zip"},
				},
			}), nil
		case "api.github.com/repos/meta/zstd/releases/latest":
			d := "sha256:" + testHex('4')
			if opts.tamperZstdDigest {
				d = ""
			}
			return jsonResp(githubRelease{
				Tag: "v1.5.8",
				Assets: []githubAsset{
					{Name: "zstd-v1.5.8-win64.zip", State: "uploaded", Digest: d, Size: 1200000, URL: "https://github.com/meta/zstd/releases/download/v1.5.8/zstd-v1.5.8-win64.zip"},
				},
			}), nil
		case "api.github.com/repos/git-for-windows/git/releases/latest":
			return jsonResp(githubRelease{
				Tag: "v2.57.0.windows.2",
				Assets: []githubAsset{
					{Name: "Git-2.57.0.2-64-bit.exe", State: "uploaded", Digest: "sha256:" + testHex('5'), Size: 65000000, URL: "https://github.com/git-for-windows/git/releases/download/v2.57.0.windows.2/Git-2.57.0.2-64-bit.exe"},
				},
			}), nil
		case "api.github.com/repos/PowerShell/PowerShell/releases":
			return jsonResp(pwsh), nil
		case "cloud-images.ubuntu.com/releases/streams/v1/com.ubuntu.cloud:released:download.json":
			payload := map[string]any{
				"products": map[string]any{
					"com.ubuntu.cloud:server:24.04:arm64": map[string]any{
						"versions": map[string]any{
							"20261017": map[string]any{"items": map[string]any{"disk1.img": map[string]any{"sha256": testHex('0'), "size": 600000000}}},
							"20261220": map[string]any{"items": map[string]any{"disk1.img": map[string]any{"sha256": testHex('a'), "size": 620000000}}},
						},
					},
					"com.ubuntu.cloud:server:24.04:amd64": map[string]any{
						"versions": map[string]any{
							"20261220": map[string]any{"items": map[string]any{"disk1.img": map[string]any{"sha256": testHex('b'), "size": 630000000}}},
						},
					},
				},
			}
			b, _ := json.Marshal(payload)
			if opts.padUbuntuStream > 0 {
				b = append(b, bytes.Repeat([]byte(" "), opts.padUbuntuStream)...)
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(b))}, nil
		case "cloud-images.ubuntu.com/releases/noble/release-20261220/SHA256SUMS":
			return textResp(testHex('a') + " *ubuntu-24.04-server-cloudimg-arm64.img\n" +
				testHex('b') + " *ubuntu-24.04-server-cloudimg-amd64.img\n"), nil
		case "cloud-images.ubuntu.com/releases/noble/release-20261220/unpacked/SHA256SUMS":
			return textResp(testHex('c') + " *ubuntu-24.04-server-cloudimg-amd64-vmlinuz-generic\n" +
				testHex('d') + " *ubuntu-24.04-server-cloudimg-amd64-initrd-generic\n"), nil
		default:
			return &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("not found"))}, nil
		}
	})
	return updater{
		client:     &http.Client{Transport: transport},
		githubAPI:  defaultGitHubAPI,
		ubuntuBase: defaultUbuntuBase,
	}
}

func TestRunUpdatesAndSkipsNonMSIPowerShell(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pins.json")
	initial, err := pins.Current().Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, initial, 0o600); err != nil {
		t.Fatal(err)
	}
	// Pad Ubuntu SimpleStreams beyond 8 MiB to verify the feed-specific 64 MiB limit works.
	u := fakeUpdater(fakeFeedOpts{padUbuntuStream: 9 << 20})

	var dryOut bytes.Buffer
	changes, err := run(context.Background(), u, path, false, &dryOut)
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if len(changes) != 8 {
		t.Fatalf("expected 8 changes, got %d (%v)", len(changes), changes)
	}
	if !strings.Contains(dryOut.String(), "warning: PowerShell skipped v7.7.1") {
		t.Fatalf("expected PowerShell skip warning, got:\n%s", dryOut.String())
	}
	afterDry, _ := os.ReadFile(path)
	if !bytes.Equal(afterDry, initial) {
		t.Fatal("dry run modified pins.json")
	}

	var writeOut bytes.Buffer
	if _, err := run(context.Background(), u, path, true, &writeOut); err != nil {
		t.Fatalf("write run: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pins.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("updated pins invalid: %v", err)
	}
	if got.UbuntuNobleARM64.Release != "release-20261220" ||
		got.UbuntuNobleAMD64.KernelSHA256 != testHex('c') ||
		got.ActionsRunner.WinX64.Version != "2.340.0" ||
		got.WindowsTools.Git.Version != "2.57.0.windows.2" ||
		got.WindowsTools.PowerShell.Version != "7.6.11" ||
		got.WindowsTools.VSBuildTools != pins.Current().WindowsTools.VSBuildTools {
		t.Fatalf("unexpected updated manifest: %+v", got)
	}

	var secondOut bytes.Buffer
	changes, err = run(context.Background(), u, path, true, &secondOut)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if len(changes) != 0 {
		t.Fatalf("expected idempotent second run, got %v", changes)
	}
}

func TestRunRetainsPowerShellWhenNoMSIFound(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins.json")
	initial, _ := pins.Current().Marshal()
	if err := os.WriteFile(path, initial, 0o600); err != nil {
		t.Fatal(err)
	}
	u := fakeUpdater(fakeFeedOpts{
		pwshReleases: []githubRelease{
			{Tag: "v7.7.1", Assets: []githubAsset{{Name: "PowerShell-7.7.1-win-x64.zip", State: "uploaded", Digest: "sha256:" + testHex('9'), Size: 100}}},
		},
	})
	var out bytes.Buffer
	if _, err := run(context.Background(), u, path, true, &out); err != nil {
		t.Fatalf("expected graceful retain when no MSI found, got: %v", err)
	}
	if !strings.Contains(out.String(), "warning: PowerShell retained") {
		t.Fatalf("expected retain warning, got:\n%s", out.String())
	}
	raw, _ := os.ReadFile(path)
	got, err := pins.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got.WindowsTools.PowerShell != pins.Current().WindowsTools.PowerShell {
		t.Fatalf("PowerShell pin changed unexpectedly: %+v", got.WindowsTools.PowerShell)
	}
}

func TestRunRejectsOversizedStreamAndMissingDigest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins.json")
	initial, _ := pins.Current().Marshal()
	if err := os.WriteFile(path, initial, 0o600); err != nil {
		t.Fatal(err)
	}
	u := fakeUpdater(fakeFeedOpts{tamperZstdDigest: true})
	if _, err := run(context.Background(), u, path, true, &bytes.Buffer{}); err == nil {
		t.Fatal("expected failure when release asset lacks sha256 digest")
	}

	uOver := fakeUpdater(fakeFeedOpts{padUbuntuStream: 2048})
	uOver.streamsLimit = 1024
	if _, err := run(context.Background(), uOver, path, false, &bytes.Buffer{}); err == nil {
		t.Fatal("expected failure when Ubuntu stream exceeds configured limit")
	}
}

func TestRunNeverDowngradesPowerShellAndReportsSizeChanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pins.json")
	initial, _ := pins.Current().Marshal()
	if err := os.WriteFile(path, initial, 0o600); err != nil {
		t.Fatal(err)
	}
	// Only an older 7.4.17 MSI exists: must retain current 7.6.10 instead of downgrading.
	u := fakeUpdater(fakeFeedOpts{
		pwshReleases: []githubRelease{
			{Tag: "v7.4.17", Assets: []githubAsset{{Name: "PowerShell-7.4.17-win-x64.msi", State: "uploaded", Digest: "sha256:" + testHex('8'), Size: 105000000, URL: "https://github.com/PowerShell/PowerShell/releases/download/v7.4.17/PowerShell-7.4.17-win-x64.msi"}}},
		},
	})
	var out bytes.Buffer
	if _, err := run(context.Background(), u, path, true, &out); err != nil {
		t.Fatalf("run: %v", err)
	}
	if !strings.Contains(out.String(), "is older") {
		t.Fatalf("expected downgrade-prevention warning, got:\n%s", out.String())
	}
	raw, _ := os.ReadFile(path)
	got, err := pins.Decode(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got.WindowsTools.PowerShell != pins.Current().WindowsTools.PowerShell {
		t.Fatalf("PowerShell downgraded to %+v", got.WindowsTools.PowerShell)
	}

	// Same-version size change prints explicit size diff instead of "2.339.1 -> 2.339.1".
	c := runnerChange("actions_runner.linux_x64",
		pins.RunnerPin{Version: "2.339.1", SHA256: testHex('1'), Size: 100},
		pins.RunnerPin{Version: "2.339.1", SHA256: testHex('1'), Size: 200},
	)
	if !strings.Contains(c.after, "size 100 -> 200") {
		t.Fatalf("expected size detail in change summary, got %+v", c)
	}
}
