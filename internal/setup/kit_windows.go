package setup

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/GomerPiles/bivouac/internal/config"
)

// ExportKit publishes routing and the runtime together. No guest disk, home
// inventory or credential store is needed to provision fresh Ubuntu guests.
func ExportKit(ctx context.Context, c *config.Config, dir string) error {
	pool, err := PoolFromConfig(c)
	if err != nil {
		return err
	}
	dst, err := filepath.Abs(dir)
	if err != nil || checkLinuxParent(filepath.Dir(dst)) != nil {
		return errors.New("choose a private local directory for the kit")
	}
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		return errors.New("choose a new kit directory")
	}
	stage, err := os.MkdirTemp(filepath.Dir(dst), ".kit-*")
	if err != nil {
		return errors.New("cannot stage the kit. Check the destination folder")
	}
	defer func() { _ = os.RemoveAll(stage) }()
	runtime := filepath.Join(stage, RuntimeFolder)
	pool.RuntimeSHA256, err = configuredRuntime(ctx, c, runtime)
	if err != nil {
		return err
	}
	if err := VerifyRuntime(ctx, runtime, pool.RuntimeSHA256); err != nil {
		return err
	}
	data, err := pool.Encode()
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(stage, "pool.toml"), data, 0600); err != nil {
		return errors.New("cannot write kit profile")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if !publishRuntime(stage, dst) {
		return errors.New("cannot publish kit without replacing an existing directory")
	}
	return nil
}

// CheckPoolRuntime compares the installed files without needing the original kit.
func CheckPoolRuntime(ctx context.Context, c *config.Config, pin string) error {
	got, err := configuredRuntime(ctx, c, "")
	if err != nil {
		return err
	}
	if !strings.EqualFold(got, pin) {
		return errors.New("installed Linux runtime differs from the trusted pool profile")
	}
	return nil
}

func configuredRuntime(ctx context.Context, c *config.Config, dest string) (string, error) {
	var linux *config.Crosvm
	for _, p := range c.Providers {
		if p.Type == "crosvm" {
			linux = p.Crosvm
		}
	}
	if linux == nil {
		return "", errors.New("a configured Crosvm provider is required for a pool kit")
	}
	pins := make(map[string]string)
	remaining := int64(maxLinuxTools)
	for _, tool := range []struct{ source, dir, name string }{
		{linux.Binary, "runtime", "crosvm.exe"},
		{linux.QemuImg, "qemu", "qemu-img.exe"},
	} {
		if err := copyKitTools(ctx, tool.source, dest, tool.dir, tool.name, &remaining, pins); err != nil {
			return "", err
		}
	}
	if !strings.EqualFold(pins["runtime/crosvm.exe"], linux.BinarySHA256) || !strings.EqualFold(pins["runtime/"+gfxstreamDLL], linux.GfxstreamSHA256) {
		return "", errors.New("runtime is incomplete or differs from the configured Crosvm and gfxstream pins")
	}
	return runtimeDigest(pins), ctx.Err()
}

// Existing installations can keep the two tools in separate directories or
// side by side. Only each executable and its adjacent DLLs travel with it.
func copyKitTools(ctx context.Context, source, dest, folder, name string, remaining *int64, pins map[string]string) error {
	dir := filepath.Dir(source)
	if !filepath.IsLocal(filepath.Base(source)) || !strings.EqualFold(filepath.Ext(source), ".exe") || (name == "qemu-img.exe" && !strings.EqualFold(filepath.Base(source), name)) || checkLinuxParent(dir) != nil {
		return errors.New("expected local Crosvm and qemu-img.exe tools in plain directories")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return errors.New("cannot open runtime source")
	}
	defer func() { _ = root.Close() }()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil || dest != "" && os.MkdirAll(filepath.Join(dest, folder), 0700) != nil {
		return errors.New("cannot stage runtime tools")
	}
	files := map[string]string{name: filepath.Base(source)}
	for _, entry := range entries {
		if !strings.EqualFold(filepath.Ext(entry.Name()), ".dll") {
			continue
		}
		if !linuxDLL(entry.Name()) || len(files) >= 256 {
			return errors.New("unportable runtime DLL layout")
		}
		target := entry.Name()
		if strings.EqualFold(target, gfxstreamDLL) {
			target = gfxstreamDLL
		}
		if _, duplicate := files[target]; duplicate {
			return errors.New("duplicate runtime DLL")
		}
		files[target] = entry.Name()
	}
	for target, src := range files {
		var output string
		if dest != "" {
			output = filepath.Join(dest, folder, target)
		}
		pin, n, err := copyTool(ctx, root, src, output, *remaining)
		if err != nil {
			return errors.Join(ctx.Err(), errors.New("cannot copy runtime tools. Check for missing files, links and free space"))
		}
		pins[folder+"/"+target] = pin
		*remaining -= n
	}
	return nil
}
