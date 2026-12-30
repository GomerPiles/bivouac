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

	"github.com/GomerPiles/bivouac/internal/hcs"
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

func verifyBundle(dir string, guests setup.WindowsGuests) error {
	for _, file := range []struct{ name, pin string }{{"bivouac-vmhost.exe", bundledVMHostSHA256}, {"bivouac-linux-amd64", bundledLinuxHelperSHA256}} {
		if file.name == "bivouac-vmhost.exe" && guests.Windows != "hcs" || file.name == "bivouac-linux-amd64" && !guests.Linux {
			continue
		}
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
			return "", windows.ERROR_MORE_DATA
		}
		selected = path
	}
	if selected == "" {
		return "", os.ErrNotExist
	}
	return selected, nil
}

// Only the read-only factory source may be selected by the caller. The
// destination and service executable never come from the source manifest.
func installSetupHost(ctx context.Context, account, source string) error {
	installed, _, err := vmhost.ServiceState()
	if err != nil || installed {
		return errors.New("cannot establish that the VM host service is absent")
	}
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return err
	}
	dir := filepath.Join(base, "bivouac", "vmhost")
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
	if _, err = hcs.GPUAssignment(ctx, ""); err != nil {
		return err
	}
	image, err := installHCSImage(ctx, dir, source)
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
	if err = winhost.CreateAdminDir(dest); err != nil {
		return err
	}
	binary := filepath.Join(dest, "bivouac.exe")
	configPath := filepath.Join(dest, "vmhost.json")
	if err = winhost.WriteAdminFile(binary, payload); err != nil {
		return errors.Join(err, os.Remove(dest))
	}
	if err = winhost.WriteAdminFile(configPath, b); err != nil {
		return errors.Join(err, os.Remove(binary), os.Remove(dest))
	}
	if err = vmhost.Install(binary, configPath, cfg); err == nil {
		return nil
	}
	// Registration can fail after CreateService. A service that could still
	// reference these paths takes precedence over reclaiming the files.
	if exists, _, checkErr := vmhost.ServiceState(); exists || checkErr != nil {
		return errors.Join(err, checkErr)
	}
	return errors.Join(err, removeServiceFiles(dest))
}

func removeServiceFiles(dest string) error {
	var result error
	for _, file := range []string{"root", "vmhost.json", "bivouac.exe", "."} {
		if err := os.Remove(filepath.Join(dest, file)); err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, err)
		}
	}
	return result
}

func (w wizard) ensureHost(ctx context.Context) (vmhost.Info, error) {
	source := w.flags["hcs-image-dir"]
	if info, err := hcsSnapshot(ctx); err == nil {
		if source != "" {
			return vmhost.Info{}, errors.New(existingHCSHelp)
		}
		return info, vmhost.NewClient().CheckGPU(ctx)
	}
	installed, state, err := vmhost.ServiceState()
	if err != nil {
		return vmhost.Info{}, errors.New("cannot query VM host service permissions")
	}
	if installed && source != "" {
		return vmhost.Info{}, errors.New(existingHCSHelp)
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
		if source == "" {
			source, err = w.value("hcs-image-dir", "Trusted factory directory containing disk.vhdx and manifest.json, or auto for the protected images and incoming folders", "auto")
			if err != nil {
				return vmhost.Info{}, err
			}
			if source == "auto" {
				source = ""
			}
		}
		if err := previewHCSImage(w.out, source); err != nil {
			return vmhost.Info{}, err
		}
		answer, err := w.confirm("", "Install and start the VM host service for this account?", false)
		if err != nil || !answer {
			return vmhost.Info{}, errors.New("setup requires a VM host")
		}
		if err = elevateSetup(ctx, installHost, source); err != nil {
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
	info, err := hcsSnapshot(ctx)
	if err != nil {
		return vmhost.Info{}, err
	}
	return info, vmhost.NewClient().CheckGPU(ctx)
}
