// Package pins owns the single embedded catalog of SHA-256-pinned upstream
// inputs used across image factories and setup flows. Update it via
// `go run ./tools/bump-pins`.
package pins

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

//go:embed pins.json
var rawPins []byte

type Manifest struct {
	UbuntuNobleARM64 UbuntuARM64   `json:"ubuntu_noble_arm64"`
	UbuntuNobleAMD64 UbuntuAMD64   `json:"ubuntu_noble_amd64"`
	ActionsRunner    ActionsRunner `json:"actions_runner"`
	WindowsTools     WindowsTools  `json:"windows_tools"`
}

type UbuntuARM64 struct {
	Release string `json:"release"`
	Image   string `json:"image"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

type UbuntuAMD64 struct {
	Release      string `json:"release"`
	DiskSHA256   string `json:"disk_sha256"`
	KernelSHA256 string `json:"kernel_sha256"`
	InitrdSHA256 string `json:"initrd_sha256"`
}

type ActionsRunner struct {
	LinuxARM64 RunnerPin `json:"linux_arm64"`
	LinuxX64   RunnerPin `json:"linux_x64"`
	WinX64     RunnerPin `json:"win_x64"`
}

type RunnerPin struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

type WindowsTools struct {
	Zstd         ToolPin `json:"zstd"`
	Git          ToolPin `json:"git"`
	PowerShell   ToolPin `json:"powershell"`
	VSBuildTools ToolPin `json:"vs_buildtools"`
}

type ToolPin struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
}

// Current returns a fresh validated copy of the embedded pins manifest.
func Current() Manifest {
	m, err := Decode(bytes.NewReader(rawPins))
	if err != nil {
		panic("invalid embedded pins.json: " + err.Error())
	}
	return m
}

// Decode parses and validates a pins.json stream, rejecting unknown fields.
func Decode(r io.Reader) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, err
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Manifest{}, errors.New("trailing data after pins manifest")
	}
	if err := m.Validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Marshal encodes a validated manifest in canonical indented JSON.
func (m Manifest) Marshal() ([]byte, error) {
	if err := m.Validate(); err != nil {
		return nil, err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// Validate checks format invariants for every pinned input.
func (m Manifest) Validate() error {
	if !validUbuntuRelease(m.UbuntuNobleARM64.Release) {
		return errors.New("invalid ubuntu_noble_arm64 release")
	}
	if !strings.HasSuffix(m.UbuntuNobleARM64.Image, ".img") || strings.ContainsAny(m.UbuntuNobleARM64.Image, `/\`) {
		return errors.New("invalid ubuntu_noble_arm64 image filename")
	}
	if !validSHA256(m.UbuntuNobleARM64.SHA256) || m.UbuntuNobleARM64.Size <= 0 {
		return errors.New("invalid ubuntu_noble_arm64 digest or size")
	}
	if !validUbuntuRelease(m.UbuntuNobleAMD64.Release) {
		return errors.New("invalid ubuntu_noble_amd64 release")
	}
	for name, digest := range map[string]string{
		"disk":   m.UbuntuNobleAMD64.DiskSHA256,
		"kernel": m.UbuntuNobleAMD64.KernelSHA256,
		"initrd": m.UbuntuNobleAMD64.InitrdSHA256,
	} {
		if !validSHA256(digest) {
			return fmt.Errorf("invalid ubuntu_noble_amd64 %s sha256", name)
		}
	}
	for target, rp := range map[string]RunnerPin{
		"linux_arm64": m.ActionsRunner.LinuxARM64,
		"linux_x64":   m.ActionsRunner.LinuxX64,
		"win_x64":     m.ActionsRunner.WinX64,
	} {
		if !validSemver3(rp.Version) || !validSHA256(rp.SHA256) || rp.Size <= 0 {
			return fmt.Errorf("invalid actions_runner.%s pin", target)
		}
	}
	for name, tp := range map[string]ToolPin{
		"zstd":          m.WindowsTools.Zstd,
		"git":           m.WindowsTools.Git,
		"powershell":    m.WindowsTools.PowerShell,
		"vs_buildtools": m.WindowsTools.VSBuildTools,
	} {
		if tp.Version == "" || !validHTTPSURL(tp.URL) || !validSHA256(tp.SHA256) {
			return fmt.Errorf("invalid windows_tools.%s pin", name)
		}
	}
	return nil
}

// URL returns the canonical GitHub release archive URL for target ("linux-arm64", "linux-x64", "win-x64").
func (r RunnerPin) URL(target string) string {
	return "https://github.com/actions/runner/releases/download/v" + r.Version + "/" + r.Filename(target)
}

// Filename returns the canonical archive filename for target.
func (r RunnerPin) Filename(target string) string {
	ext := ".tar.gz"
	if target == "win-x64" {
		ext = ".zip"
	}
	return "actions-runner-" + target + "-" + r.Version + ext
}

// URLs returns primary and archive Ubuntu cloud image URLs.
func (u UbuntuARM64) URLs() []string {
	return []string{
		"https://cloud-images.ubuntu.com/releases/noble/" + u.Release + "/" + u.Image,
		"https://cloud-images-archive.ubuntu.com/releases/noble/" + u.Release + "/" + u.Image,
	}
}

// BaseURL returns the Ubuntu cloud image directory URL for the dated release.
func (u UbuntuAMD64) BaseURL() string {
	return "https://cloud-images.ubuntu.com/releases/noble/" + u.Release + "/"
}

func validSHA256(s string) bool {
	return len(s) == sha256.Size*2 && strings.Trim(s, "0123456789abcdef") == ""
}

func validHTTPSURL(s string) bool {
	return strings.HasPrefix(s, "https://") && !strings.ContainsAny(s, "?# \t\r\n")
}

func validUbuntuRelease(s string) bool {
	date, ok := strings.CutPrefix(s, "release-")
	return ok && len(date) == 8 && strings.Trim(date, "0123456789") == ""
}

func validSemver3(v string) bool {
	if len(v) < 5 || len(v) > 20 || strings.Count(v, ".") != 2 {
		return false
	}
	for part := range strings.SplitSeq(v, ".") {
		if len(part) == 0 || len(part) > 4 || (len(part) > 1 && part[0] == '0') || strings.Trim(part, "0123456789") != "" {
			return false
		}
	}
	return true
}
