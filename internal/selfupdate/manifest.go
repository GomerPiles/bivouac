// Package selfupdate implements signed, contract-aware verification, staging,
// atomic replacement, and offline rollback for bivouac host binaries and their
// pinned companion binaries.
package selfupdate

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
)

const (
	// SchemaVersion is the release.json format version.
	SchemaVersion = 1
	// CrosvmContract identifies the required Windows VMM command and runtime interface.
	CrosvmContract = 1
	// DefaultRepo is the canonical GitHub repository publishing bivouac releases.
	DefaultRepo = "GomerPiles/bivouac"
	// MaxArchiveBytes bounds downloaded release bundle size (256 MiB).
	MaxArchiveBytes = 256 << 20
	// MaxManifestBytes bounds release.json and signature downloads.
	MaxManifestBytes = 1 << 20

	signatureDomain = "bivouac-release-v1\n"
)

// DefaultPublicKey is the base64-encoded Ed25519 public key used to verify
// official release.json signatures. Until the project publishes a release
// signing key, this is empty and operators must either supply [update].public_key
// or build with -ldflags "-X github.com/GomerPiles/bivouac/internal/selfupdate.DefaultPublicKey=...".
var DefaultPublicKey = ""

// Manifest is the signed metadata published alongside each GitHub release.
type Manifest struct {
	Schema      int              `json:"schema"`
	Version     string           `json:"version"`
	PublishedAt time.Time        `json:"published_at"`
	Contracts   Contracts        `json:"contracts"`
	Assets      map[string]Asset `json:"assets"`
}

// Contracts records binary/image protocol compatibility versions so hosts can
// warn or refuse incompatible upgrades before draining.
type Contracts struct {
	Crosvm              int    `json:"crosvm,omitempty"`
	GuestAgentVersion   int    `json:"guest_agent_version"`
	WindowsContract     int    `json:"windows_contract"`
	VZLinuxRecipe       string `json:"vz_linux_recipe,omitempty"`
	VZLinuxSourceSHA256 string `json:"vz_linux_source_sha256,omitempty"`
	VZLinuxRunnerSHA256 string `json:"vz_linux_runner_sha256,omitempty"`
}

// Asset describes one platform bundle archive and its pinned companion hashes.
type Asset struct {
	RuntimeSHA256     string `json:"runtime_sha256,omitempty"`
	Name              string `json:"name"`
	URL               string `json:"url"`
	SHA256            string `json:"sha256"`
	Size              int64  `json:"size"`
	LinuxHelperSHA256 string `json:"linux_helper_sha256,omitempty"`
	VMHostSHA256      string `json:"vmhost_sha256,omitempty"`
}

// ParsePublicKey decodes a base64-encoded 32-byte Ed25519 public key.
func ParsePublicKey(encoded string) (ed25519.PublicKey, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, errors.New("release signing public key is not configured")
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("invalid Ed25519 release public key")
	}
	return ed25519.PublicKey(raw), nil
}

// Sign produces a base64 Ed25519 signature over canonical domain-separated release.json bytes.
func Sign(priv ed25519.PrivateKey, rawManifest []byte) (string, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return "", errors.New("invalid Ed25519 private key")
	}
	msg := append([]byte(signatureDomain), rawManifest...)
	sig := ed25519.Sign(priv, msg)
	return base64.StdEncoding.EncodeToString(sig), nil
}

// VerifySignature verifies a base64 Ed25519 signature over rawManifest.
func VerifySignature(pub ed25519.PublicKey, rawManifest []byte, sigBase64 string) error {
	if len(pub) != ed25519.PublicKeySize {
		return errors.New("invalid Ed25519 public key")
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sigBase64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("invalid release signature encoding")
	}
	msg := append([]byte(signatureDomain), rawManifest...)
	if !ed25519.Verify(pub, msg, sig) {
		return errors.New("release signature verification failed")
	}
	return nil
}

// DecodeManifest parses and validates a release.json payload, rejecting unknown fields.
func DecodeManifest(raw []byte) (Manifest, error) {
	var m Manifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("decode release manifest: %w", err)
	}
	if err := dec.Decode(new(any)); !errors.Is(err, io.EOF) {
		return Manifest{}, errors.New("trailing data in release manifest")
	}
	if err := m.Validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// Validate checks structural and cryptographic format invariants of a Manifest.
func (m Manifest) Validate() error {
	if m.Schema != SchemaVersion {
		return fmt.Errorf("unsupported release manifest schema %d", m.Schema)
	}
	if !ValidVersion(m.Version) {
		return fmt.Errorf("invalid release version %q", m.Version)
	}
	if m.PublishedAt.IsZero() {
		return errors.New("release manifest missing published_at")
	}
	if m.Contracts.GuestAgentVersion < 1 || m.Contracts.WindowsContract < 1 {
		return errors.New("release manifest has invalid contract versions")
	}
	if m.Contracts.VZLinuxSourceSHA256 != "" && !validSHA256(m.Contracts.VZLinuxSourceSHA256) {
		return errors.New("release manifest has invalid vz_linux_source_sha256")
	}
	if m.Contracts.VZLinuxRunnerSHA256 != "" && !validSHA256(m.Contracts.VZLinuxRunnerSHA256) {
		return errors.New("release manifest has invalid vz_linux_runner_sha256")
	}
	if len(m.Assets) == 0 {
		return errors.New("release manifest lists no assets")
	}
	for platform, a := range m.Assets {
		if platform != "darwin/arm64" && platform != "windows/amd64" {
			return fmt.Errorf("unsupported release platform %q", platform)
		}
		if platform == "windows/amd64" && (m.Contracts.Crosvm < 1 || !validSHA256(a.RuntimeSHA256) || !validSHA256(a.LinuxHelperSHA256) || !validSHA256(a.VMHostSHA256)) {
			return errors.New("missing Windows runtime contract or invalid companion digest")
		}
		if a.Name == "" || strings.ContainsAny(a.Name, `/\`) {
			return fmt.Errorf("invalid asset name for %s", platform)
		}
		if !strings.HasPrefix(a.URL, "https://github.com/") || strings.ContainsAny(a.URL, "?# \t\r\n") {
			return fmt.Errorf("invalid asset URL for %s", platform)
		}
		if !validSHA256(a.SHA256) || a.Size <= 0 || a.Size > MaxArchiveBytes {
			return fmt.Errorf("invalid asset digest or size for %s", platform)
		}
		if a.LinuxHelperSHA256 != "" && !validSHA256(a.LinuxHelperSHA256) {
			return fmt.Errorf("invalid linux_helper_sha256 for %s", platform)
		}
		if a.VMHostSHA256 != "" && !validSHA256(a.VMHostSHA256) {
			return fmt.Errorf("invalid vmhost_sha256 for %s", platform)
		}
	}
	return nil
}

// ValidVersion accepts canonical semver tags like "v1.2.3" or "1.2.3".
func ValidVersion(v string) bool {
	_, err := parseSemver(v)
	return err == nil
}

type semver struct {
	major, minor, patch int
}

func parseSemver(raw string) (semver, error) {
	v := strings.TrimPrefix(raw, "v")
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return semver{}, fmt.Errorf("invalid semver %q", raw)
	}
	var nums [3]int
	for i, p := range parts {
		if len(p) == 0 || len(p) > 6 || (len(p) > 1 && p[0] == '0') || strings.Trim(p, "0123456789") != "" {
			return semver{}, fmt.Errorf("invalid semver %q", raw)
		}
		n, err := strconv.Atoi(p)
		if err != nil {
			return semver{}, fmt.Errorf("invalid semver %q", raw)
		}
		nums[i] = n
	}
	return semver{nums[0], nums[1], nums[2]}, nil
}

// CompareVersion compares two semver strings (-1 if a < b, 0 if equal, +1 if a > b).
func CompareVersion(a, b string) (int, error) {
	sa, err := parseSemver(a)
	if err != nil {
		return 0, err
	}
	sb, err := parseSemver(b)
	if err != nil {
		return 0, err
	}
	switch {
	case sa.major != sb.major:
		if sa.major < sb.major {
			return -1, nil
		}
		return 1, nil
	case sa.minor != sb.minor:
		if sa.minor < sb.minor {
			return -1, nil
		}
		return 1, nil
	case sa.patch != sb.patch:
		if sa.patch < sb.patch {
			return -1, nil
		}
		return 1, nil
	default:
		return 0, nil
	}
}

// Tag returns the canonical v-prefixed release tag for a valid version.
func Tag(v string) string {
	return "v" + strings.TrimPrefix(v, "v")
}

func validSHA256(s string) bool {
	return len(s) == sha256.Size*2 && strings.Trim(s, "0123456789abcdef") == ""
}
