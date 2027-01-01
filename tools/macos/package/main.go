// Command package builds the signed Apple Silicon macOS bundle from the
// repository root, pinning the matching static Linux ARM64 guest helper.
package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/selfupdate"
	"github.com/GomerPiles/bivouac/internal/vm"
)

const (
	archive      = "bivouac-darwin-arm64.tar.gz"
	manager      = "bivouac"
	helper       = "bivouac-linux-arm64"
	entitlements = "tools/macos/bivouac.entitlements"
)

func main() {
	out := flag.String("out", "dist", "output directory")
	sign := flag.String("sign", "-", "codesign identity ('-' for ad-hoc local signing)")
	ver := flag.String("version", "", "optional release version stamped into bivouac version (e.g. v0.1.0)")
	pubKey := flag.String("public-key", "", "optional ML-DSA-87 release signing public key (mldsa87:<base64>) stamped into bivouac")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*out, *sign, *ver, *pubKey); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(filepath.Join(*out, archive))
	fmt.Println(filepath.Join(*out, archive+".sha256"))
}

func run(out, signIdentity, ver, pubKey string) error {
	if runtime.GOOS != "darwin" {
		return errors.New("packaging the signed macOS bundle requires macOS (/usr/bin/codesign)")
	}
	license, err := os.ReadFile("LICENSE")
	if err != nil {
		return errors.New("run go run ./tools/macos/package from the repository root")
	}
	if _, err := os.Stat(entitlements); err != nil {
		return fmt.Errorf("missing %s: run from the repository root", entitlements)
	}
	pubKey, err = canonicalPublicKey(pubKey)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(out, 0o750); err != nil {
		return err
	}
	if err := checkOutput(out); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(out, ".package-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	if err := build(stage, helper, "linux", ver, pubKey); err != nil {
		return err
	}
	overlay, err := pinHelper(stage)
	if err != nil {
		return err
	}
	if err := build(stage, manager, "darwin", ver, pubKey, "-overlay="+overlay); err != nil {
		return err
	}
	if err := signBinary(filepath.Join(stage, manager), signIdentity); err != nil {
		return err
	}
	return publish(stage, out, license)
}

func canonicalPublicKey(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	pub, err := selfupdate.ParsePublicKey(raw)
	if err != nil {
		return "", fmt.Errorf("invalid --public-key: %w", err)
	}
	return selfupdate.FormatPublicKey(pub)
}

func build(stage, name, system, ver, pubKey string, extra ...string) error {
	ldflags := "-s -w"
	if ver != "" {
		ldflags += " -X main.buildVersion=" + ver
	}
	if pubKey != "" {
		ldflags += " -X github.com/GomerPiles/bivouac/internal/selfupdate.DefaultPublicKey=" + pubKey
	}
	args := []string{"build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=" + ldflags, "-o", filepath.Join(stage, name)}
	// #nosec G204 -- fixed go toolchain build invocation with controlled staging arguments.
	cmd := exec.Command("go", append(append(args, extra...), "./cmd/bivouac")...)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOARCH=arm64", "GOOS="+system, "GOFLAGS=", "GOWORK=off")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build %s: %w", name, err)
	}
	return nil
}

func signBinary(path, identity string) error {
	// #nosec G204 -- fixed /usr/bin/codesign invocation with explicit entitlements path.
	cmd := exec.Command("/usr/bin/codesign", "--force", "--sign", identity, "--entitlements", entitlements, path)
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("codesign %s: %w", filepath.Base(path), err)
	}
	return vm.CheckEntitlement(context.Background(), path)
}

// Compile the Linux guest helper pin into the CLI without modifying the checkout.
func pinHelper(stage string) (string, error) {
	guest, err := os.ReadFile(filepath.Join(stage, helper))
	if err != nil {
		return "", err
	}
	pins := fmt.Sprintf(`//go:build darwin && arm64

package main

const bundledLinuxHelperSHA256 = "%x"
`, sha256.Sum256(guest))
	replacement := filepath.Join(stage, "bundle_darwin.go")
	if err := os.WriteFile(replacement, []byte(pins), 0o600); err != nil {
		return "", err
	}
	payload, err := json.Marshal(map[string]map[string]string{
		"Replace": {"cmd/bivouac/bundle_darwin.go": replacement},
	})
	if err != nil {
		return "", err
	}
	overlay := filepath.Join(stage, "overlay.json")
	return overlay, os.WriteFile(overlay, payload, 0o600)
}

func checkOutput(out string) error {
	for _, file := range []string{archive, archive + ".sha256"} {
		path := filepath.Join(out, file)
		if _, err := os.Lstat(path); err == nil {
			return &os.PathError{Op: "publish", Path: path, Err: os.ErrExist}
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	return nil
}

func publish(stage, out string, license []byte) error {
	if err := checkOutput(out); err != nil {
		return err
	}
	path := filepath.Join(out, archive)
	f, err := os.CreateTemp(out, ".archive-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(f.Name()) }()
	sum := sha256.New()
	gz := gzip.NewWriter(io.MultiWriter(f, sum))
	gz.ModTime = time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	tw := tar.NewWriter(gz)
	if err := errors.Join(contents(tw, stage, license), tw.Close(), gz.Close(), f.Sync(), f.Close()); err != nil {
		return err
	}
	sidecar, err := os.CreateTemp(out, ".checksum-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(sidecar.Name()) }()
	_, writeErr := fmt.Fprintf(sidecar, "%x  %s\n", sum.Sum(nil), archive)
	if err := errors.Join(writeErr, sidecar.Sync(), sidecar.Close()); err != nil {
		return err
	}
	// Publish the complete archive last. Links never replace concurrent output.
	if err := os.Link(sidecar.Name(), path+".sha256"); err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err != nil {
		return errors.Join(err, os.Remove(path+".sha256"))
	}
	return nil
}

func contents(tw *tar.Writer, stage string, license []byte) error {
	var sums strings.Builder
	modTime := time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)
	addBytes := func(name string, data []byte, mode int64) error {
		h := &tar.Header{
			Name:     name,
			Mode:     mode,
			Size:     int64(len(data)),
			ModTime:  modTime,
			Typeflag: tar.TypeReg,
		}
		if err := tw.WriteHeader(h); err != nil {
			return err
		}
		if _, err := tw.Write(data); err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(data), name)
		return nil
	}
	addFile := func(name string, mode int64) error {
		data, err := os.ReadFile(filepath.Join(stage, name))
		if err != nil {
			return err
		}
		return addBytes(name, data, mode)
	}
	for _, name := range []string{manager, helper} {
		if err := addFile(name, 0o755); err != nil {
			return err
		}
	}
	if err := addBytes("LICENSE", license, 0o644); err != nil {
		return err
	}
	if err := addBytes("README.txt", []byte(firstUse), 0o644); err != nil {
		return err
	}
	return addBytes("SHA256SUMS", []byte(sums.String()), 0o644)
}

const firstUse = `Bivouac for Apple Silicon macOS (darwin/arm64)

Extract this archive to a private local folder such as ~/.local/bivouac.
Keep bivouac-linux-arm64 beside bivouac. In Terminal run

    ./bivouac setup --plan

The preview checks Apple Silicon virtualization entitlement, rootless
networking, DNS, disk space, Tartelet slot coexistence and discovered local
VMs without making changes.

For guided setup (Linux ARM64, macOS ARM64, or both), run

    ./bivouac setup

Press Enter to accept defaults in brackets.
- Linux ARM64 builds a verified Ubuntu 24.04 baseline automatically (~2 min)
  with Git, Docker and rootless networking. No external tools required.
- macOS ARM64 imports a local/Tart macOS VM copy-on-write and automatically
  downloads and verifies the latest official GitHub Actions runner.
  To prepare a fresh macOS VM once, mount this directory in the VM and run:
      sudo "/Volumes/My Shared Files/bivouac/bivouac" guest macos install-agent
- To connect a new Mac or Windows PC to the same GitHub runner pool, export
  routing settings without credentials on any configured host:
      ./bivouac setup --export-pool pool.toml
  Transfer pool.toml and the GitHub App PEM separately, then run:
      ./bivouac setup --pool pool.toml

Test baselines offline before joining GitHub with:
    ./bivouac setup --check-linux
    ./bivouac setup --check-macos

Day-2 controls (same commands on macOS and Windows):
    ./bivouac start             start or resume accepting jobs in the background
    ./bivouac status            show mode, active guests, budgets and errors
    ./bivouac restart           finish jobs, exit and start again
    ./bivouac shutdown          finish active jobs and exit
    ./bivouac shutdown --force  cancel active jobs, destroy owned guests and exit
    ./bivouac runner status     inspect automatic Actions runner updates

Enable sign-in startup during setup or later with ./bivouac install.
See ./bivouac setup --help for unattended flags.
`
