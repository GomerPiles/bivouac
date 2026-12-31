// Package winruntime defines the Windows runtime identity used by the packager,
// release signer and host updater.
package winruntime

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"strings"
)

const Folder = "bivouac-runtime"

// Digest takes slash-relative file names and lowercase SHA-256 hashes.
func Digest(files map[string]string) (string, error) {
	h := sha256.New()
	seen := make(map[string]bool)
	counts := make(map[string]int)
	for _, rel := range slices.Sorted(maps.Keys(files)) {
		dir, name, _ := strings.Cut(rel, "/")
		key := strings.ToLower(rel)
		counts[dir]++
		if (dir != "qemu" && dir != "runtime") || counts[dir] > 256 || seen[key] ||
			strings.ContainsAny(name, "/\\,:\r\n") || (rel != "qemu/qemu-img.exe" && rel != "runtime/crosvm.exe" && !strings.EqualFold(path.Ext(name), ".dll")) {
			return "", errors.New("unexpected Windows runtime file")
		}
		seen[key] = true
		pin := files[rel]
		if len(pin) != 64 || strings.Trim(pin, "0123456789abcdef") != "" {
			return "", errors.New("invalid runtime file digest")
		}
		_, _ = fmt.Fprintf(h, "%s\x00%s\n", rel, pin)
	}
	for _, name := range []string{"qemu/qemu-img.exe", "runtime/crosvm.exe", "runtime/gfxstream_backend.dll"} {
		if files[name] == "" {
			return "", fmt.Errorf("missing Windows runtime tool %s", name)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
