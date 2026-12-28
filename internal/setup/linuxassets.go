package setup

import (
	"errors"
	"path/filepath"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/provider/crosvm"
)

// CheckLinux checks staged files before setup creates a controller or root.
// Host OpenSSH availability belongs to the Windows prerequisite check.
func CheckLinux(c config.Crosvm) error {
	for _, path := range []string{c.Root, c.Binary, c.QemuImg, c.Baseline, c.Kernel, c.Initrd, c.Helper, c.SSHKey} {
		if !filepath.IsAbs(path) || len(filepath.VolumeName(path)) > 2 {
			return errors.New("setup for Linux requires absolute local paths including an explicit guest SSH key")
		}
	}
	o := crosvm.Options{
		CloudRoot: c.CloudRoot,
		Name:      "linux", ControllerID: "setup", Root: c.Root,
		Binary: c.Binary, BinarySHA256: c.BinarySHA256, GfxstreamSHA256: c.GfxstreamSHA256, QemuImg: c.QemuImg,
		BaselineName: c.BaselineName, Baseline: c.Baseline,
		Kernel: c.Kernel, KernelSHA256: c.KernelSHA256,
		Initrd: c.Initrd, InitrdSHA256: c.InitrdSHA256,
	}
	return crosvm.CheckPreparedInputs(o, crosvm.SSHOptions{User: c.User, Key: c.SSHKey, Helper: c.Helper})
}
