//go:build windows && amd64

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/linuxguest"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/setup"
)

func cloudSource(path string) (setup.CloudImage, error) {
	if path == "" {
		return setup.UbuntuImage(), nil
	}
	var src setup.CloudImage
	b, err := readSetupFile(path, 65536)
	if err != nil {
		return src, errors.New("cannot read cloud image manifest")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&src) != nil || dec.Decode(new(any)) != io.EOF || src.Disk == "" || src.Kernel == "" || src.Initrd == "" {
		return src, errors.New("expected trusted JSON with Disk, DiskSHA256, Kernel, KernelSHA256, Initrd and InitrdSHA256")
	}
	return src, nil
}

// cloud-init accepts JSON as YAML. Only the public key reaches the seed.
func cloudData(public string) ([]byte, error) {
	user := map[string]any{"name": linuxguest.CloudUser, "lock_passwd": true, "sudo": "ALL=(ALL) NOPASSWD:ALL", "shell": "/bin/bash", "ssh_authorized_keys": []string{public}}
	marker := map[string]string{"path": "/run/bivouac-cloud", "permissions": "0600", "content": linuxguest.CloudMarker}
	cfg := map[string]any{
		"users": []any{user}, "write_files": []any{marker}, "disable_root": true, "ssh_pwauth": false,
		"ssh_deletekeys": true, "ssh_quiet_keygen": true, "no_ssh_fingerprints": true,
		"growpart": map[string]any{"mode": "auto", "devices": []string{"/"}}, "resize_rootfs": true,
	}
	data, err := json.Marshal(cfg)
	return append([]byte("#cloud-config\n"), data...), err
}

func (w wizard) cloudLinux(ctx context.Context, l paths.Layout) (config.Crosvm, error) {
	var guest config.Crosvm
	src, err := cloudSource(w.flags["linux-cloud"])
	if err != nil {
		return guest, err
	}
	exe, err := os.Executable()
	if err != nil {
		return guest, err
	}
	bin := filepath.Dir(exe)
	tools, pin := filepath.Join(bin, setup.RuntimeFolder, bundledCrosvmSHA256), bundledCrosvmSHA256
	managed := pin != "" && w.flags["linux-runtime"] == ""
	if !managed {
		if w.flags["linux-runtime"] == "" {
			_, _ = fmt.Fprintln(w.out, "This download omits the patched Crosvm and qemu-img tools. Extract the Windows release ZIP or supply a separately verified runtime directory and its digest.")
		}
		tools, err = w.value("linux-runtime", "Trusted Bivouac runtime directory", "")
		if err != nil {
			return guest, err
		}
		tools, err = filepath.Abs(tools)
		if err != nil {
			return guest, err
		}
		pin, err = w.value("runtime-sha256", "Runtime SHA-256 from the trusted build", "")
		if err != nil {
			return guest, err
		}
	}
	guest, err = setup.ImportRuntime(ctx, tools, pin, filepath.Join(l.BaselineInputs, "runtime"))
	if err != nil {
		return guest, err
	}
	if bundledLinuxHelperSHA256 != "" && w.flags["linux-helper"] == "" {
		guest.Helper = filepath.Join(bin, "bivouac-linux-amd64")
	} else {
		guest.Helper, err = w.value("linux-helper", "Absolute path to the Linux guest helper", "")
		if err != nil {
			return guest, err
		}
	}
	if _, err := linuxguest.HelperSHA256(guest.Helper); err != nil {
		return guest, errors.New("cannot verify Linux guest helper")
	}
	_, _ = fmt.Fprintln(w.out, "Staging Ubuntu 24.04 LTS. Checking the disk, kernel and initrd against SHA-256 pins and expanding a private 24 GiB disk.")
	staged, err := setup.StageCloudImage(ctx, filepath.Join(l.BaselineInputs, "cloud"), guest.QemuImg, src)
	if err != nil {
		return guest, err
	}
	key, public, err := setup.CloudKey(filepath.Join(filepath.Dir(l.State), "guest-keys"))
	if err != nil {
		return guest, err
	}
	data, err := cloudData(public)
	if err != nil {
		return guest, err
	}
	seed, err := setup.CloudSeed(filepath.Join(l.BaselineInputs, "seeds"), data)
	if err != nil {
		return guest, err
	}
	image, err := readSetupFile(seed, 4<<20)
	if err != nil || len(image) != 4<<20 {
		return guest, errors.New("invalid NoCloud seed")
	}
	seedPin := fmt.Sprintf("%x", sha256.Sum256(image))
	guest.ManagedRuntime = managed
	guest.CloudRoot = true
	guest.Root = filepath.Join(l.VMs, "linux")
	guest.User, guest.SSHKey = linuxguest.CloudUser, key
	guest.GPU = true
	guest.Baseline, guest.BaselineName = staged.Disk, "ubuntu-cloud"
	guest.Kernel, guest.KernelSHA256 = staged.Kernel, staged.KernelSHA256
	guest.Initrd, guest.InitrdSHA256 = staged.Initrd, staged.InitrdSHA256
	_, _ = fmt.Fprintln(w.out, "Preparing Ubuntu for CI. The first boot installs Git, build tools, Docker, graphics drivers and a verified GitHub runner. Allow up to 45 minutes.")
	return w.captureLinux(ctx, l, guest, cloudInputs{seed: seed, seedPin: seedPin, diskPin: staged.DiskSHA256}, (*crosvmTrial).run)
}
