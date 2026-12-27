//go:build windows && amd64

package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/imagefactory"
	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/GomerPiles/bivouac/internal/vmhost"
	"github.com/GomerPiles/bivouac/internal/winhost"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

func verifyCompanion(path, pin string) ([]byte, error) {
	if len(pin) != sha256.Size*2 {
		return nil, errors.New("use the packaged Windows x64 download for automatic installation")
	}
	data, err := readSetupFile(path, 256<<20)
	if err != nil {
		return nil, errors.New("missing packaged binary. Extract the whole download together")
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != pin {
		return nil, errors.New("packaged binary does not match this build. Extract a fresh copy")
	}
	return data, nil
}

func verifyBundle(dir string) error {
	for _, file := range []struct{ name, pin string }{{"bivouac-vmhost.exe", bundledVMHostSHA256}, {"bivouac-linux-amd64", bundledLinuxHelperSHA256}} {
		if _, err := verifyCompanion(filepath.Join(dir, file.name), file.pin); err != nil {
			return fmt.Errorf("%s: %w", file.name, err)
		}
	}
	return nil
}

func preparedWindowsImage(dir string, valid func(string) bool) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	var selected string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		if _, err := imagefactory.GuestName(entry.Name()); err != nil {
			continue
		}
		path := filepath.Join(dir, entry.Name(), "disk.vhdx")
		if !valid(path) {
			continue
		}
		if selected != "" {
			return "", errors.New("multiple Windows images. Select one with a manual VM host configuration")
		}
		selected = path
	}
	if selected == "" {
		return "", os.ErrNotExist
	}
	return selected, nil
}

// No file or command paths come from the unelevated caller. Stage the exact
// bytes we hashed, since the extracted download can change after verification.
func installSetupHost(ctx context.Context, account string) error {
	installed, _, err := vmhost.ServiceState()
	if err != nil || installed {
		return errors.New("cannot establish that the VM host service is absent")
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return err
	}
	dir := filepath.Join(base, "bivouac", "vmhost")
	images := filepath.Join(dir, "images")
	if err = winhost.CheckProtected(dir); err != nil {
		return guestTaskExit(windows.ERROR_FILE_NOT_FOUND)
	}
	if err = vmhost.ProtectedRoot(images); err != nil {
		return err
	}
	image, err := preparedWindowsImage(images, vmhost.SetupImage)
	if errors.Is(err, os.ErrNotExist) {
		source := filepath.Join(dir, "incoming")
		if _, err = os.Lstat(source); errors.Is(err, os.ErrNotExist) {
			return guestTaskExit(windows.ERROR_FILE_NOT_FOUND)
		}
		image, err = imagefactory.ImportPrepared(ctx, source, images)
		if err != nil || !vmhost.SetupImage(image) {
			return guestTaskExit(windows.ERROR_INVALID_DATA)
		}
	}
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	payload, err := verifyCompanion(filepath.Join(filepath.Dir(exe), "bivouac-vmhost.exe"), bundledVMHostSHA256)
	if err != nil {
		return err
	}
	sizing, err := setup.Size(hostinfo.Get())
	if err != nil {
		return err
	}
	id := newID() + newID()
	dest := filepath.Join(dir, "service-"+id)
	cfg := vmhost.Config{Controller: id, Root: filepath.Join(dest, "root"), Accounts: []string{account}, Images: map[string]string{"windows": image}, MaxInstances: 1, MaxCPU: uint32(sizing.CPU), MaxMemoryMB: uint64(sizing.MemoryGB) * 1024, GPUDriverCache: true} // #nosec G115 -- Size caps the guest at 8 CPUs and 8 GiB.
	if err = cfg.Validate(); err != nil {
		return err
	}
	b, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	if err = vmhost.ProtectedRoot(dest); err != nil {
		return err
	}
	binary := filepath.Join(dest, "bivouac.exe")
	configPath := filepath.Join(dest, "vmhost.json")
	if err = publishNew(binary, payload); err != nil {
		return err
	}
	if err = publishNew(configPath, b); err != nil {
		return err
	}
	return vmhost.Install(binary, configPath, cfg)
}

func (w wizard) ensureHost(ctx context.Context) (vmhost.Info, error) {
	snapshot := func() (vmhost.Info, error) {
		call, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		return vmhost.NewClient().Info(call)
	}
	if info, err := snapshot(); err == nil {
		return info, nil
	}
	installed, state, err := vmhost.ServiceState()
	if err != nil {
		return vmhost.Info{}, errors.New("cannot query VM host service permissions")
	}
	if installed && state != svc.Stopped {
		return vmhost.Info{}, errors.New("the existing VM host is unavailable. Check its status and account permissions")
	}
	if !installed {
		if w.on("non-interactive") {
			return vmhost.Info{}, errors.New("install the HCS VM host with interactive setup before running unattended")
		}
		if bundledVMHostSHA256 == "" {
			return vmhost.Info{}, errors.New("use the Windows download or install the VM host manually")
		}
		if _, err := fmt.Fprintln(w.out, "Setup uses one protected factory image under %ProgramFiles%\\bivouac\\vmhost\\images. If absent, it imports a trusted copy from the adjacent incoming folder."); err != nil {
			return vmhost.Info{}, err
		}
		answer, err := w.confirm("", "Install and start the VM host service for this account?", false)
		if err != nil || !answer {
			return vmhost.Info{}, errors.New("setup requires a VM host")
		}
		if err = elevateSetup(ctx, installHost); err != nil {
			return vmhost.Info{}, err
		}
	} else {
		answer, err := w.confirm("start-vmhost", "Start the installed VM host service?", false)
		if err != nil || !answer {
			return vmhost.Info{}, errors.New("start the installed VM host or supply --start-vmhost")
		}
	}
	start, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	if err = vmhost.StartService(start); err != nil {
		return vmhost.Info{}, err
	}
	return snapshot()
}
