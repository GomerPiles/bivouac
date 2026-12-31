package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/GomerPiles/bivouac/internal/winruntime"
)

const (
	maxExtractedBytes = 512 << 20
	maxArchiveEntries = 256
)

// StagedBundle holds verified extracted binaries ready for atomic installation.
type StagedBundle struct {
	Dir       string
	Version   string
	Platform  string
	Checksums map[string]string // relative slash path -> sha256
}

// ExtractAndVerify unpacks a verified tar.gz (macOS) or zip (Windows) release
// archive into destDir, enforces path hygiene and bounds, checks every file
// against bundled SHA256SUMS, and verifies companion binary hashes against asset.
func ExtractAndVerify(archivePath, destDir, platform, version string, asset Asset) (StagedBundle, error) {
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return StagedBundle{}, err
	}
	var err error
	switch platform {
	case "darwin/arm64":
		err = extractTarGz(archivePath, destDir)
	case "windows/amd64":
		err = extractZip(archivePath, destDir)
	default:
		return StagedBundle{}, fmt.Errorf("unsupported platform %q", platform)
	}
	if err != nil {
		return StagedBundle{}, err
	}
	sums, err := readAndVerifyChecksums(destDir)
	if err != nil {
		return StagedBundle{}, err
	}
	if err := verifyRequiredFiles(platform, sums, asset); err != nil {
		return StagedBundle{}, err
	}
	return StagedBundle{Dir: destDir, Version: version, Platform: platform, Checksums: sums}, nil
}

func cleanArchiveMember(name string) (string, error) {
	if name == "" || strings.HasPrefix(name, "/") || strings.HasPrefix(name, `\`) || strings.Contains(name, `\`) {
		return "", fmt.Errorf("unsafe archive path %q", name)
	}
	cleaned := filepath.ToSlash(filepath.Clean(name))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return "", fmt.Errorf("unsafe archive path %q", name)
	}
	return cleaned, nil
}

func extractTarGz(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip release archive: %w", err)
	}
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	var total int64
	entries := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read release archive: %w", err)
		}
		entries++
		if entries > maxArchiveEntries {
			return errors.New("release archive exceeds entry limit")
		}
		if h.Typeflag != tar.TypeReg {
			return fmt.Errorf("release archive contains non-regular entry %q", h.Name)
		}
		rel, err := cleanArchiveMember(h.Name)
		if err != nil {
			return err
		}
		if h.Size < 0 || total+h.Size > maxExtractedBytes {
			return errors.New("release archive exceeds extracted size limit")
		}
		mode := os.FileMode(0o600)
		if h.Mode&0o111 != 0 {
			mode = 0o755
		}
		if err := writeExtractedFile(destDir, rel, tr, h.Size, mode); err != nil {
			return err
		}
		total += h.Size
	}
}

func extractZip(archivePath, destDir string) error {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open zip release archive: %w", err)
	}
	defer func() { _ = zr.Close() }()
	if len(zr.File) > maxArchiveEntries {
		return errors.New("release archive exceeds entry limit")
	}
	var total int64
	for _, zf := range zr.File {
		if zf.Mode()&os.ModeSymlink != 0 || zf.FileInfo().IsDir() {
			return fmt.Errorf("release archive contains unsupported entry %q", zf.Name)
		}
		rel, err := cleanArchiveMember(zf.Name)
		if err != nil {
			return err
		}
		if zf.UncompressedSize64 > maxExtractedBytes || total+int64(zf.UncompressedSize64) > maxExtractedBytes {
			return errors.New("release archive exceeds extracted size limit")
		}
		rc, err := zf.Open()
		if err != nil {
			return err
		}
		mode := os.FileMode(0o600)
		if zf.Mode()&0o111 != 0 {
			mode = 0o755
		}
		writeErr := writeExtractedFile(destDir, rel, rc, int64(zf.UncompressedSize64), mode)
		if err := errors.Join(writeErr, rc.Close()); err != nil {
			return err
		}
		total += int64(zf.UncompressedSize64)
	}
	return nil
}

func writeExtractedFile(destDir, rel string, r io.Reader, size int64, mode os.FileMode) error {
	target := filepath.Join(destDir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
		return err
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(r, size+1))
	if err == nil && n != size {
		err = fmt.Errorf("extracted size mismatch for %s", rel)
	}
	if err == nil {
		err = out.Sync()
	}
	if err = errors.Join(err, out.Close()); err != nil {
		_ = os.Remove(target)
		return err
	}
	return nil
}

func readAndVerifyChecksums(dir string) (map[string]string, error) {
	f, err := os.Open(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		return nil, errors.New("release archive missing SHA256SUMS")
	}
	defer func() { _ = f.Close() }()
	sums := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			return nil, errors.New("malformed SHA256SUMS entry")
		}
		digest := strings.ToLower(fields[0])
		rel, err := cleanArchiveMember(fields[1])
		if err != nil || !validSHA256(digest) {
			return nil, fmt.Errorf("invalid SHA256SUMS entry %q", fields[1])
		}
		actual, err := hashFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil || actual != digest {
			return nil, fmt.Errorf("SHA256SUMS mismatch for %s", rel)
		}
		if sums[rel] != "" || rel == "SHA256SUMS" || rel != fields[1] {
			return nil, errors.New("duplicate or noncanonical SHA256SUMS entry")
		}
		sums[rel] = digest
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(sums) == 0 {
		return nil, errors.New("release archive SHA256SUMS is empty")
	}
	err = filepath.WalkDir(dir, func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if rel != "SHA256SUMS" && sums[filepath.ToSlash(rel)] == "" {
			return errors.New("release archive contains an unlisted file")
		}
		return nil
	})
	return sums, err
}

// InspectWindowsArchive gives the signer the same bounded extraction and
// file verification as the updater, without executing the packaged binaries.
func InspectWindowsArchive(archive string) (map[string]string, error) {
	dir, err := os.MkdirTemp("", "bivouac-manifest-*")
	if err != nil {
		return nil, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err = extractZip(archive, dir); err != nil {
		return nil, err
	}
	sums, err := readAndVerifyChecksums(dir)
	if err != nil {
		return nil, err
	}
	if err := checkWindowsFiles(sums); err != nil {
		return nil, err
	}
	return sums, nil
}

func checkWindowsFiles(sums map[string]string) error {
	for _, name := range []string{"bivouac.exe", "bivouac-vmhost.exe", "bivouac-linux-amd64", "THIRD-PARTY-NOTICES.txt"} {
		if sums[name] == "" {
			return fmt.Errorf("windows bundle missing %s", name)
		}
	}
	return nil
}

// WindowsRuntimePin identifies the one runtime shipped in a Windows archive.
func WindowsRuntimePin(sums map[string]string) (string, error) {
	const root = winruntime.Folder + "/"
	files := make(map[string]string)
	var pin string
	for path := range sums {
		if !strings.HasPrefix(path, root) {
			if strings.HasPrefix(strings.ToLower(path), root) {
				return "", errors.New("noncanonical Windows runtime path")
			}
			continue
		}
		dir, rel, ok := strings.Cut(strings.TrimPrefix(path, root), "/")
		if !ok || !validSHA256(dir) || pin != "" && pin != dir {
			return "", errors.New("invalid Windows runtime layout")
		}
		pin = dir
		files[rel] = sums[path]
	}
	actual, err := winruntime.Digest(files)
	if err != nil {
		return "", err
	}
	if actual != pin {
		return "", errors.New("the Windows runtime digest differs from its directory name")
	}
	return pin, nil
}

func verifyRequiredFiles(platform string, sums map[string]string, asset Asset) error {
	switch platform {
	case "darwin/arm64":
		if sums["bivouac"] == "" {
			return errors.New("macOS bundle missing bivouac")
		}
		if sums["bivouac-linux-arm64"] == "" {
			return errors.New("macOS bundle missing bivouac-linux-arm64")
		}
		if asset.LinuxHelperSHA256 != "" && sums["bivouac-linux-arm64"] != asset.LinuxHelperSHA256 {
			return errors.New("bivouac-linux-arm64 hash does not match signed manifest")
		}
	case "windows/amd64":
		pin, err := WindowsRuntimePin(sums)
		if err != nil {
			return err
		}
		if pin != asset.RuntimeSHA256 {
			return errors.New("runtime differs from the signed Windows manifest")
		}
		if err := checkWindowsFiles(sums); err != nil {
			return err
		}
		if asset.LinuxHelperSHA256 != "" && sums["bivouac-linux-amd64"] != asset.LinuxHelperSHA256 {
			return errors.New("bivouac-linux-amd64 hash does not match signed manifest")
		}
		if asset.VMHostSHA256 != "" && sums["bivouac-vmhost.exe"] != asset.VMHostSHA256 {
			return errors.New("bivouac-vmhost.exe hash does not match signed manifest")
		}
	}
	return nil
}

// hashFile returns the lowercase hex SHA-256 digest of a regular file.
// It preserves os.ErrNotExist so callers can distinguish absent optional files.
func hashFile(path string) (string, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("stat %s: %w", path, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("expected regular file at %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
