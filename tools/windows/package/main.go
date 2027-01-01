// Command package builds the Windows x64 download from the repository root.
package main

import (
	"archive/zip"
	"bytes"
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
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/selfupdate"
	"github.com/GomerPiles/bivouac/internal/setup"
)

const (
	archive = "bivouac-windows-amd64.zip"
	manager = "bivouac.exe"
	vmhost  = "bivouac-vmhost.exe"
	helper  = "bivouac-linux-amd64"
)

func main() {
	out := flag.String("out", "dist", "output directory")
	runtimeDir := flag.String("runtime-dir", "", "include a separately built runtime from DIR with runtime/crosvm.exe, runtime/gfxstream_backend.dll, qemu/qemu-img.exe, adjacent DLLs and THIRD-PARTY-NOTICES.txt")
	ver := flag.String("version", "", "optional release version stamped into bivouac version (e.g. v0.1.0)")
	pubKey := flag.String("public-key", "", "optional ML-DSA-87 release signing public key (mldsa87:<base64>) stamped into bivouac")
	flag.Parse()
	if flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(*out, *runtimeDir, *ver, *pubKey); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(filepath.Join(*out, archive))
	fmt.Println(filepath.Join(*out, archive+".sha256"))
}

func run(out, runtimeDir, ver, pubKey string) error {
	if ver != "" && runtimeDir == "" {
		return errors.New("packaging a Windows release requires --runtime-dir from tools/crosvm/Build.ps1")
	}
	license, err := os.ReadFile("LICENSE")
	if err != nil {
		return errors.New("run go run ./tools/windows/package from the repository root")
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
	var runtimePin string
	if runtimeDir != "" {
		runtimePin, err = setup.StageRuntime(context.Background(), runtimeDir, stage)
		if err != nil {
			return err
		}
	}
	if err := build(stage, helper, "linux", ver, pubKey); err != nil {
		return err
	}
	if err := build(stage, vmhost, "windows", ver, pubKey); err != nil {
		return err
	}
	overlay, err := pinPayloads(stage, runtimePin)
	if err != nil {
		return err
	}
	if err := build(stage, manager, "windows", ver, pubKey, "-overlay="+overlay); err != nil {
		return err
	}
	if err := publish(stage, out, license); err != nil {
		return err
	}
	if runtimePin != "" {
		fmt.Println("Crosvm runtime SHA-256", runtimePin)
	}
	return nil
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
	cmd := exec.Command("go", append(append(args, extra...), "./cmd/bivouac")...)
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOARCH=amd64", "GOAMD64=v1", "GOOS="+system, "GOFLAGS=", "GOWORK=off")
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("build %s: %w", name, err)
	}
	return nil
}

// Compile payload pins into the CLI without changing the source checkout.
func pinPayloads(stage, runtimePin string) (string, error) {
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
const bundledCrosvmSHA256 = %q
`, sha256.Sum256(host), sha256.Sum256(guest), runtimePin)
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
	z := zip.NewWriter(io.MultiWriter(f, sum))
	if err := errors.Join(contents(z, stage, license), z.Close(), f.Sync(), f.Close()); err != nil {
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
	// Publish the complete ZIP last. Links never replace concurrent output.
	if err := os.Link(sidecar.Name(), path+".sha256"); err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); err != nil {
		return errors.Join(err, os.Remove(path+".sha256"))
	}
	return nil
}

func contents(z *zip.Writer, stage string, license []byte) error {
	var sums strings.Builder
	add := func(name string, data io.Reader, mode os.FileMode) error {
		h := zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Date(1980, 1, 1, 0, 0, 0, 0, time.UTC)}
		h.SetMode(mode)
		w, err := z.CreateHeader(&h)
		if err != nil {
			return err
		}
		sum := sha256.New()
		if _, err := io.Copy(io.MultiWriter(w, sum), data); err != nil {
			return err
		}
		fmt.Fprintf(&sums, "%x  %s\n", sum.Sum(nil), name)
		return nil
	}
	addFile := func(name string, mode os.FileMode) error {
		f, err := os.Open(filepath.Join(stage, filepath.FromSlash(name)))
		if err != nil {
			return err
		}
		return errors.Join(add(name, f, mode), f.Close())
	}
	for _, name := range []string{manager, vmhost, helper} {
		if err := addFile(name, 0o755); err != nil {
			return err
		}
	}
	if versions, err := os.ReadDir(filepath.Join(stage, setup.RuntimeFolder)); !errors.Is(err, os.ErrNotExist) {
		if err != nil || len(versions) != 1 || !versions[0].IsDir() {
			return errors.New("expected one staged runtime")
		}
		root := setup.RuntimeFolder + "/" + versions[0].Name()
		if err := addFile(setup.RuntimeNotices, 0o644); err != nil {
			return err
		}
		for _, dir := range []string{"qemu", "runtime"} {
			files, err := os.ReadDir(filepath.Join(stage, root, dir))
			if err != nil {
				return err
			}
			for _, file := range files {
				if err := addFile(root+"/"+dir+"/"+file.Name(), 0o755); err != nil {
					return err
				}
			}
		}
	}
	if err := add("LICENSE", bytes.NewReader(license), 0o644); err != nil {
		return err
	}
	if err := add("README.txt", strings.NewReader(firstUse), 0o644); err != nil {
		return err
	}
	return add("SHA256SUMS", strings.NewReader(sums.String()), 0o644)
}

const firstUse = `Bivouac for Windows x64

Extract the ZIP to a private local folder such as
%LOCALAPPDATA%\bivouac-bin. Keep bivouac-vmhost.exe and
bivouac-linux-amd64 beside bivouac.exe. In a normal PowerShell window run

    .\bivouac.exe setup --plan

The preview checks host prerequisites without making changes. Choose
--runners windows, --runners linux or --runners both (default) for setup
and preview. Both share one job slot. The default Windows Sandbox can
reach the host and LAN. Use it only for trusted jobs. It disables the
shared cache for all guests.

Keep the release's bivouac-runtime folder beside bivouac.exe. To verify
the runtime and companion files without starting a VM, run

    .\bivouac.exe setup --check-runtime

For a new pool run .\bivouac.exe setup. To join an existing pool, obtain
a trusted pool.toml (setup --export-pool pool.toml on a pool member).
Transfer the App PEM separately. In the extracted folder run

    .\bivouac.exe setup --pool .\pool.toml

Enter accepts the choice in brackets. Review Windows changes and restart
if prompted, then repeat setup. Check AMD SVM Mode or Intel VT-x in UEFI
if setup cannot confirm virtualization.

For Linux jobs, choose Ubuntu for a clean install. This downloads a verified Ubuntu
24.04 LTS cloud image, creates a local key and provisions a disposable VM
with Git, Docker and a GitHub runner. The release ZIP includes the tools.
Local builds without bivouac-runtime need separate Linux inputs.
See THIRD-PARTY-NOTICES.txt for the included tools.
Use setup --check-linux --linux ubuntu to test without joining a pool.
A custom Ubuntu cloud image or a prepared Linux bundle is also supported.

HCS is recommended for dedicated Windows CI with guarded networking.
Preview with setup --plan --windows hcs. Use an existing VM host or pass
--hcs-image-dir with a protected factory disk.vhdx and manifest.json.
Only run trusted jobs on all providers, including HCS.

Choose auto-pause on a shared PC to finish jobs and pause intake while active.
Enable sign-in startup in setup or later with bivouac install.
Use bivouac start to accept jobs, shutdown to finish jobs and exit,
shutdown --force to cancel and exit, or restart to finish jobs and resume.
These commands control Bivouac only. See setup --help for automation.

See https://github.com/GomerPiles/bivouac/blob/main/docs/operations.md#windows-host
`
