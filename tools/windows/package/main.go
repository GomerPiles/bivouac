// Command package builds the Windows x64 download from the repository root.
package main

import (
	"archive/zip"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	archive = "bivouac-windows-amd64.zip"
	manager = "bivouac.exe"
	vmhost  = "bivouac-vmhost.exe"
	helper  = "bivouac-linux-amd64"
)

func main() {
	out := flag.String("out", "dist", "output directory")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*out); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(filepath.Join(*out, archive))
	fmt.Println(filepath.Join(*out, archive+".sha256"))
}

func run(out string) error {
	license, err := os.ReadFile("LICENSE")
	if err != nil {
		return errors.New("run go run ./tools/windows/package from the repository root")
	}
	if err := os.MkdirAll(out, 0o750); err != nil {
		return err
	}
	stage, err := os.MkdirTemp(out, ".package-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(stage) }()
	if err := build(stage, helper, "linux"); err != nil {
		return err
	}
	if err := build(stage, vmhost, "windows"); err != nil {
		return err
	}
	overlay, err := pinPayloads(stage)
	if err != nil {
		return err
	}
	if err := build(stage, manager, "windows", "-overlay="+overlay); err != nil {
		return err
	}
	return publish(stage, out, license)
}

func build(stage, name, system string, extra ...string) error {
	args := []string{"build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", filepath.Join(stage, name)}
	cmd := exec.Command("go", append(append(args, extra...), "./cmd/bivouac")...)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOARCH=amd64", "GOAMD64=v1", "GOOS="+system, "GOFLAGS=", "GOWORK=off")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build %s: %w", name, err)
	}
	return nil
}

// Compile both pins into the CLI without changing the source checkout.
func pinPayloads(stage string) (string, error) {
	host, err := os.ReadFile(filepath.Join(stage, vmhost))
	if err != nil {
		return "", err
	}
	guest, err := os.ReadFile(filepath.Join(stage, helper))
	if err != nil {
		return "", err
	}
	pins := fmt.Sprintf(`package main

const bundledVMHostSHA256 = "%x"
const bundledLinuxHelperSHA256 = "%x"
`, sha256.Sum256(host), sha256.Sum256(guest))
	replacement := filepath.Join(stage, "bundle_windows.go")
	if err := os.WriteFile(replacement, []byte(pins), 0o600); err != nil {
		return "", err
	}
	payload, err := json.Marshal(map[string]map[string]string{
		"Replace": {"cmd/bivouac/bundle_windows.go": replacement},
	})
	if err != nil {
		return "", err
	}
	overlay := filepath.Join(stage, "overlay.json")
	return overlay, os.WriteFile(overlay, payload, 0o600)
}

func publish(stage, out string, license []byte) error {
	path := filepath.Join(out, archive)
	const exclusive = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	f, err := os.OpenFile(path, exclusive, 0o600)
	if err != nil {
		return err
	}
	sum := sha256.New()
	z := zip.NewWriter(io.MultiWriter(f, sum))
	if err := errors.Join(contents(z, stage, license), z.Close(), f.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	sidecar, err := os.OpenFile(path+".sha256", exclusive, 0o600)
	if err != nil {
		return errors.Join(err, os.Remove(path))
	}
	_, writeErr := fmt.Fprintf(sidecar, "%x  %s\n", sum.Sum(nil), archive)
	if err := errors.Join(writeErr, sidecar.Close()); err != nil {
		return errors.Join(err, os.Remove(path+".sha256"), os.Remove(path))
	}
	return nil
}

func contents(z *zip.Writer, stage string, license []byte) error {
	var sums strings.Builder
	add := func(name string, data []byte, mode os.FileMode) error {
		h := zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)}
		h.SetMode(mode)
		w, err := z.CreateHeader(&h)
		if err != nil {
			return err
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256(data), name)
		return nil
	}
	for _, name := range []string{manager, vmhost, helper} {
		data, err := os.ReadFile(filepath.Join(stage, name))
		if err != nil {
			return err
		}
		if err := add(name, data, 0o755); err != nil {
			return err
		}
	}
	if err := add("LICENSE", license, 0o644); err != nil {
		return err
	}
	if err := add("README.txt", []byte(firstUse), 0o644); err != nil {
		return err
	}
	return add("SHA256SUMS", []byte(sums.String()), 0o644)
}

const firstUse = `Bivouac for Windows x64

Extract the ZIP to a permanent local folder. Keep bivouac-vmhost.exe and
bivouac-linux-amd64 beside bivouac.exe. In a normal PowerShell window run

    .\bivouac.exe setup --plan

The preview checks host prerequisites without making changes. Setup
shares one slot between Windows and Linux. The default Windows Sandbox
can reach the host and LAN. Use it only for trusted jobs. It disables the
shared cache for both guests.

To test Windows alone before joining a pool, run

    .\bivouac.exe setup --check-sandbox

The host offers to download the runner. The test guest stays offline.

On a configured Windows host with a prepared Linux image, run

    .\bivouac.exe setup --export-pool pool.toml --pack-linux bivouac-linux.zip

For a credential-free generic disk safe to share, add --prepare-linux once
CI is off and the manager has stopped. Setup prepares and tests a copy.

Transfer both files privately to this folder. The trusted pool file pins the
Linux ZIP. Keep the dedicated guest SSH key and App PEM separate. Never copy
controller state. On the new PC run

    .\bivouac.exe setup

Press Enter for the choice in brackets. Review Windows changes and restart
if prompted, then repeat setup. Check AMD SVM Mode or Intel VT-x in UEFI
if setup cannot confirm virtualization.

Setup installs Linux and tests two disposable guests in sequence. To test
Linux alone use setup --check-linux. To build locally, use --linux-source
with native options, a bootable generic runner image and patched Crosvm.

Choose HCS for guarded networking and shared caching. Preview with
setup --plan --windows hcs. Use an existing VM host or pass --hcs-image-dir
with the protected factory folder containing disk.vhdx and manifest.json.

Run .\bivouac.exe setup --help for flags and an unattended example.
Enrollment, login startup and accepting jobs require separate approval.

See https://github.com/GomerPiles/bivouac/blob/main/docs/operations.md#windows-host
`
