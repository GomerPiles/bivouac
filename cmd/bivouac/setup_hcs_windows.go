//go:build windows && amd64

package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/hostinfo"
	"github.com/GomerPiles/bivouac/internal/imagefactory"
	"github.com/GomerPiles/bivouac/internal/provider/hcsvm"
	"github.com/GomerPiles/bivouac/internal/setup"
	"github.com/GomerPiles/bivouac/internal/vmhost"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
)

const (
	hcsImageHelp    = "no compatible Windows image. Supply --hcs-image-dir with a protected factory directory containing disk.vhdx and manifest.json. On 16 GiB PCs, bring a compatible image from a larger build host. To build one from a Windows ISO use bivouac image build --config FILE as an administrator"
	existingHCSHelp = "--hcs-image-dir is only for first installation. Select a served image with --windows-image"
)

func hcsSnapshot(ctx context.Context) (vmhost.Info, error) {
	call, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return vmhost.NewClient().Info(call)
}

func hcsPlan(ctx context.Context, out io.Writer, source string) error {
	info, err := hcsSnapshot(ctx)
	if err == nil {
		if source != "" {
			return errors.New(existingHCSHelp)
		}
		size, err := setup.Size(hostinfo.Get())
		if err != nil {
			return err
		}
		if err := vmhost.NewClient().CheckGPU(ctx); err != nil {
			return err
		}
		return describeHCSHost(out, info, size)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	installed, state, err := vmhost.ServiceState()
	if err != nil {
		return errors.New("cannot inspect the VM host service. Check service permissions")
	}
	if installed {
		if source != "" {
			return errors.New(existingHCSHelp)
		}
		if state != svc.Stopped {
			return errors.New("VM host is unavailable. Check service status and account permissions")
		}
		return errors.New("installed VM host is stopped. Use --start-vmhost during setup to check its images")
	}
	if _, err := fmt.Fprintln(out, "VM host        First installation needs administrator approval under this Windows account."); err != nil {
		return err
	}
	return previewHCSImage(out, source)
}

func describeHCSHost(out io.Writer, info vmhost.Info, size setup.Sizing) error {
	names, err := compatibleImages(info, size)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(out, "VM host        Compatible images for --windows-image  %s\n", strings.Join(names, ", "))
	return err
}

func compatibleImages(info vmhost.Info, size setup.Sizing) ([]string, error) {
	if size.CPU > int(info.MaxCPU) || uint64(size.MemoryGB)*1024 > info.MaxMemoryMB { // #nosec G115 -- Size supplies 8 GiB.
		return nil, fmt.Errorf("VM host allows %d vCPUs and %d MiB. Setup needs %d vCPUs and %d GiB for one guest", info.MaxCPU, info.MaxMemoryMB, size.CPU, size.MemoryGB)
	}
	var names []string
	for _, name := range info.Images {
		guest := info.ImageGuests[name]
		if guest.Name != "" && guest.User != "" && hcsvm.CheckInfo(info, name, uint32(size.CPU), uint64(size.MemoryGB)*1024) == nil { // #nosec G115 -- bounded by Size.
			names = append(names, name)
		}
	}
	if len(info.Images) > 0 && len(info.ImageGuests) == 0 {
		return nil, errors.New("the VM host did not report guest identities. Check its version and protected image manifests before setup. Use a matching VM host and CLI")
	}
	if len(names) == 0 {
		return nil, errors.New("no served image has a compatible guest agent and identity. Check the VM host version and rebuild the factory image with the matching CLI")
	}
	return names, nil
}

// Check each component from the volume root so an elevated import cannot
// follow a junction to a network share before checking the source ACL.
func checkHCSPath(source string) error {
	if !filepath.IsAbs(source) || filepath.Clean(source) != source || len(filepath.VolumeName(source)) != 2 || len(source) <= 3 ||
		!filepath.IsLocal(source[3:]) || strings.ContainsAny(source[3:], ":\x00\r\n") {
		return errors.New("use an absolute local directory for --hcs-image-dir")
	}
	p, err := windows.UTF16PtrFromString(source[:3])
	if err != nil || windows.GetDriveType(p) != windows.DRIVE_FIXED {
		return errors.New("the Windows image must be on a local fixed drive")
	}
	path := source[:3]
	for _, part := range strings.Split(source[3:], `\`) {
		path = filepath.Join(path, part)
		component, err := windows.UTF16PtrFromString(path)
		if err != nil {
			return err
		}
		attr, err := windows.GetFileAttributes(component)
		if err != nil {
			return err
		}
		if attr&windows.FILE_ATTRIBUTE_DIRECTORY == 0 || attr&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return errors.New("use a plain directory without links for the Windows image")
		}
	}
	return nil
}

type hcsImage struct {
	disk, source string
	bytes        int64
}

func findHCSImage(dir, source string) (hcsImage, error) {
	images := filepath.Join(dir, "images")
	if source == "" {
		if err := checkHCSPath(images); err != nil && !errors.Is(err, os.ErrNotExist) {
			return hcsImage{}, err
		}
		disk, err := preparedWindowsImage(images, vmhost.SetupImage)
		if err == nil {
			return hcsImage{disk: disk}, nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return hcsImage{}, err
		}
		source = filepath.Join(dir, "incoming")
	} else {
		source = strings.TrimRight(filepath.FromSlash(source), `\`)
	}
	if err := checkHCSPath(source); err != nil {
		return hcsImage{}, err
	}
	m, err := imagefactory.InspectPrepared(source)
	if err != nil {
		return hcsImage{}, err
	}
	dest := filepath.Join(images, m.BuildID)
	disk := filepath.Join(dest, "disk.vhdx")
	if err := checkHCSPath(dest); err == nil {
		if !vmhost.SetupImage(disk) {
			return hcsImage{}, errors.New("incompatible protected Windows build already exists")
		}
		existing, err := imagefactory.InspectPrepared(dest)
		if err != nil || !strings.EqualFold(existing.SHA256, m.SHA256) {
			return hcsImage{}, errors.New("conflicting protected Windows build")
		}
		return hcsImage{disk: disk}, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return hcsImage{}, err
	}
	return hcsImage{source: source, bytes: m.Size}, nil
}

func previewHCSImage(out io.Writer, source string) error {
	base, err := windows.KnownFolderPath(windows.FOLDERID_ProgramFiles, 0)
	if err != nil {
		return err
	}
	image, err := findHCSImage(filepath.Join(base, "bivouac", "vmhost"), source)
	switch {
	case errors.Is(err, os.ErrPermission):
		_, err = fmt.Fprintln(out, "Windows image  Administrator access required. Setup will validate the protected files after approval.")
	case errors.Is(err, os.ErrNotExist):
		return errors.New(hcsImageHelp)
	case errors.Is(err, windows.ERROR_MORE_DATA):
		return errors.New("multiple compatible images. Select a build directory with --hcs-image-dir")
	case err != nil:
		return errors.New("invalid Windows image. Use an administrator-protected local directory with a compatible factory manifest and matching disk")
	case image.disk != "":
		_, err = fmt.Fprintln(out, "Windows image  Reuse a compatible protected image without copying.")
	default:
		_, err = fmt.Fprintf(out, "Windows image  Import %.1f GiB into Program Files with 5 GiB headroom. Setup checks the disk hash during the copy.\n", float64(image.bytes)/(1<<30))
	}
	return err
}

func installHCSImage(ctx context.Context, dir, source string) (string, error) {
	image, err := findHCSImage(dir, source)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "", noHCSImage
	case errors.Is(err, windows.ERROR_MORE_DATA):
		return "", guestTaskExit(windows.ERROR_MORE_DATA)
	case err != nil:
		return "", guestTaskExit(windows.ERROR_BAD_FORMAT)
	}
	images := filepath.Join(dir, "images")
	for _, path := range []string{filepath.Dir(dir), dir, images} {
		if err := vmhost.ProtectedRoot(path); err != nil {
			return "", err
		}
	}
	if image.disk != "" {
		return image.disk, nil
	}
	disk, err := imagefactory.ImportPrepared(ctx, image.source, images)
	if err != nil || !vmhost.SetupImage(disk) {
		return "", guestTaskExit(windows.ERROR_INVALID_DATA)
	}
	return disk, nil
}
