package linuxguest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"github.com/GomerPiles/bivouac/internal/pins"
)

// Only the first boot carries the factory marker. Return a bounded stage
// name over SSH so errors never expose command output or download locations.
func provisionCloud(ctx context.Context) string {
	if runtime.GOARCH != "amd64" || os.Geteuid() != 0 {
		return "boot"
	}
	root, err := os.OpenRoot("/")
	if err != nil {
		return "boot"
	}
	defer func() { _ = root.Close() }()
	p := provisioner{root: root, commands: nativeProvisionCommands{}}
	if p.cloudStatus(ctx) != nil {
		return "boot"
	}
	marker, err := p.read("run/bivouac-cloud", 128)
	if err != nil || strings.TrimSpace(string(marker)) != CloudMarker {
		return "boot"
	}
	release, err := p.read("etc/os-release", 16384)
	if err != nil {
		return "boot"
	}
	distro, version, err := provisionDistro(release)
	if err != nil || distro != "ubuntu" || version != "24.04" {
		return "boot"
	}
	var stat syscall.Statfs_t
	if syscall.Statfs("/", &stat) != nil || stat.Bsize <= 0 || stat.Blocks < (16<<30)/uint64(stat.Bsize) {
		return "boot"
	}
	if _, err := root.Lstat("opt/actions-runner"); !errors.Is(err, os.ErrNotExist) {
		return "boot"
	}
	accounts, err := p.accounts()
	user := accounts[CloudUser]
	if err != nil || user.home != "/home/"+CloudUser || user.uid < 1000 || user.gid < 1000 {
		return "boot"
	}
	if err := root.Remove("run/bivouac-cloud"); err != nil {
		return "boot"
	}

	// The cloud image uses networkd. Replace only its resolver link, keeping
	// public DNS usable across boots without a cloud metadata service.
	link, err := root.Lstat("etc/resolv.conf")
	if err != nil {
		return "boot"
	}
	if link.Mode()&os.ModeSymlink != 0 {
		if root.Remove("etc/resolv.conf") != nil || p.install("etc/resolv.conf", []byte(publicResolverFile), 0644) != nil {
			return "boot"
		}
	} else if !link.Mode().IsRegular() {
		return "boot"
	}
	if _, err := persistentPublicDNS(ctx); err != nil {
		return "boot"
	}
	apt := func(args ...string) error {
		return p.discard(ctx, "/usr/bin/env", append([]string{"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "/usr/bin/apt-get", "-o", "Acquire::Retries=3"}, args...))
	}
	if apt("update") != nil || apt("install", "-y", "--no-install-recommends", "ca-certificates", "git", "sudo", "python3", "build-essential", "docker.io", "curl", "unzip", "zstd", "libicu74", "libssl3t64", "libkrb5-3", "liblttng-ust1t64", "libunwind8", "mesa-vulkan-drivers", "vulkan-tools") != nil {
		return "packages"
	}
	if p.discard(ctx, "/usr/sbin/modprobe", []string{"virtio_gpu"}) != nil {
		kernel, err := p.read("proc/sys/kernel/osrelease", 128)
		version := strings.TrimSpace(string(kernel))
		if err != nil || !strings.HasSuffix(version, "-generic") || strings.ContainsAny(version, " /\n\t") || apt("install", "-y", "linux-modules-extra-"+version) != nil || p.discard(ctx, "/usr/sbin/modprobe", []string{"virtio_gpu"}) != nil {
			return "graphics"
		}
	}
	if p.discard(ctx, "/usr/bin/udevadm", []string{"settle"}) != nil || !p.cloudGraphics(ctx) {
		return "graphics"
	}
	if p.install("etc/docker/daemon.json", []byte(`{"features":{"cdi":true}}`), 0644) != nil ||
		p.discard(ctx, "/usr/sbin/usermod", []string{"--append", "--groups", "docker,render,video", CloudUser}) != nil ||
		p.discard(ctx, "/usr/bin/systemctl", []string{"enable", "docker.service", "ssh.service"}) != nil ||
		p.discard(ctx, "/usr/bin/systemctl", []string{"disable", "ssh.socket"}) != nil ||
		p.cloudDisabledMarker(true) != nil {
		return "services"
	}
	if !p.cloudRunner(ctx, user) {
		return "runner"
	}
	return "ready"
}

func (p provisioner) cloudRunner(ctx context.Context, user provisionAccount) bool {
	rp := pins.Current().ActionsRunner.LinuxX64
	f, err := os.CreateTemp("/var/tmp", "bivouac-runner-*")
	if err != nil {
		return false
	}
	defer func() { _ = f.Close(); _ = os.Remove(f.Name()) }()
	if p.discard(ctx, "/usr/bin/curl", []string{"--fail", "--location", "--proto", "=https", "--proto-redir", "=https", "--silent", "--retry", "3", "--max-filesize", "1073741824", "--output", f.Name(), rp.URL("linux-x64")}) != nil {
		return false
	}
	entries, err := planProvisionArchive(f, rp.SHA256)
	if err != nil || p.extract(f, entries) != nil || p.chownRunner(user.uid, user.gid) != nil {
		return false
	}
	data, err := p.run(ctx, "/usr/sbin/runuser", []string{"-u", CloudUser, "--", "/opt/actions-runner/bin/Runner.Listener", "--version"}, nil)
	return err == nil && strings.TrimSpace(string(data)) == rp.Version
}

func (p provisioner) cloudGraphics(ctx context.Context) bool {
	files, err := filepath.Glob("/usr/share/vulkan/icd.d/gfxstream*.json")
	if err != nil || len(files) != 1 {
		return false
	}
	icd := files[0]
	deps, err := p.run(ctx, "/usr/bin/ldd", []string{cloudDriver}, nil)
	if err != nil {
		return false
	}
	data, err := cloudCDI(icd, deps)
	if err != nil || p.install("etc/cdi/ci-gpu.json", data, 0644) != nil {
		return false
	}
	var output provisionOutput
	err = p.commands.Run(ctx, "/usr/bin/env", []string{"VK_DRIVER_FILES=" + icd, "/usr/bin/vulkaninfo", "--summary"}, &output)
	return err == nil && !output.overflow && strings.Contains(string(output.data), "deviceName")
}
