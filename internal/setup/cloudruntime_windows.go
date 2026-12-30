package setup

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/GomerPiles/bivouac/internal/config"
	"golang.org/x/sys/windows"
)

func singleRuntimeLink(f *os.File) bool {
	var info windows.ByHandleFileInformation
	return windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info) == nil && info.NumberOfLinks == 1
}

// ImportRuntime rechecks both the distribution and any previously installed copy.
func ImportRuntime(ctx context.Context, src, pin, parent string) (config.Crosvm, error) {
	var zero config.Crosvm
	if _, err := hex.DecodeString(pin); len(pin) != 64 || err != nil {
		return zero, errors.New("expected the Windows runtime SHA-256")
	}
	pin = strings.ToLower(pin)
	if err := checkLinuxParent(parent); err != nil {
		return zero, err
	}
	if err := checkLinuxParent(src); err != nil {
		return zero, err
	}
	if err := os.MkdirAll(parent, 0700); err != nil {
		return zero, err
	}
	dst := filepath.Join(parent, pin)
	var tmp, stage string
	if _, err := os.Lstat(dst); errors.Is(err, os.ErrNotExist) {
		tmp, err = os.MkdirTemp(parent, ".runtime-*")
		if err != nil {
			return zero, err
		}
		defer func() { _ = os.RemoveAll(tmp) }()
		stage = filepath.Join(tmp, "verified")
	}
	got, c, err := copyRuntime(ctx, src, stage, false)
	if err != nil || got != pin {
		return zero, errors.Join(ctx.Err(), errors.New("bundled Windows runtime is missing, modified or unreadable"))
	}
	if stage == "" {
		got, c, err = copyRuntime(ctx, dst, "", false)
		if err != nil || got != pin {
			return zero, errors.Join(ctx.Err(), errors.New("existing runtime differs from the verified bundle"))
		}
		return c, nil
	}
	from, e1 := windows.UTF16PtrFromString(stage)
	to, e2 := windows.UTF16PtrFromString(dst)
	if e1 != nil || e2 != nil || windows.MoveFile(from, to) != nil {
		return zero, errors.New("cannot publish runtime without replacing an existing directory")
	}
	c.Binary = filepath.Join(dst, "runtime", "crosvm.exe")
	c.QemuImg = filepath.Join(dst, "qemu", "qemu-img.exe")
	return c, nil
}

// VerifyRuntime checks the entire distribution without creating a home or executing tools.
func VerifyRuntime(ctx context.Context, src, pin string) error {
	_, err := RuntimeTools(ctx, src, pin)
	return err
}

// RuntimeTools resolves paths and tool pins only after verifying every adjacent DLL.
func RuntimeTools(ctx context.Context, src, pin string) (config.Crosvm, error) {
	if err := checkLinuxParent(src); err != nil {
		return config.Crosvm{}, err
	}
	got, tools, err := copyRuntime(ctx, src, "", false)
	if err != nil || !strings.EqualFold(got, pin) {
		return config.Crosvm{}, errors.Join(ctx.Err(), errors.New("missing or changed Bivouac runtime. Extract a fresh copy of the Windows release or restore the complete trusted runtime directory"))
	}
	return tools, nil
}
