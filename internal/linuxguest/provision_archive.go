package linuxguest

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"
)

const provisionArchiveLimit = 1 << 30
const provisionExtractLimit = 8 << 30
const provisionEntryLimit = 100000

type provisionEntry struct {
	name, link string
	kind       byte
	size       int64
	mode       fs.FileMode
}

func provisionArchiveName(name string) (string, error) {
	if name == "" || len(name) > 4096 || strings.ContainsAny(name, "\\:\x00\r\n") || path.IsAbs(name) {
		return "", errors.New("unsafe runner archive path")
	}
	for _, part := range strings.Split(name, "/") {
		if part == ".." {
			return "", errors.New("runner archive traversal")
		}
	}
	name = path.Clean(name)
	if name == "." {
		return name, nil
	}
	if name == "" || strings.HasPrefix(name, "../") {
		return "", errors.New("unsafe runner archive path")
	}
	return name, nil
}

func provisionArchiveEntry(h *tar.Header) (provisionEntry, error) {
	name, err := provisionArchiveName(h.Name)
	if err != nil {
		return provisionEntry{}, err
	}
	e := provisionEntry{name: name, kind: h.Typeflag, size: h.Size, mode: fs.FileMode(h.Mode & 0777)}
	if name == "." && h.Typeflag != tar.TypeDir || h.Size < 0 || h.Size > provisionExtractLimit {
		return e, errors.New("invalid runner archive entry")
	}
	switch h.Typeflag {
	case tar.TypeDir, tar.TypeReg:
	case tar.TypeSymlink, tar.TypeLink:
		target := h.Linkname
		if h.Typeflag == tar.TypeSymlink {
			// #nosec G305 -- Lexical link planning only; the full plan rejects escapes/link parents, and extraction uses os.Root.
			target = path.Join(path.Dir(name), target)
		}
		// Validate the literal target first: path.Join would hide an absolute path.
		if h.Linkname == "" || path.IsAbs(h.Linkname) || strings.ContainsAny(h.Linkname, "\\:\x00\r\n") {
			return e, errors.New("unsafe runner archive link")
		}
		e.link, err = provisionArchiveName(target)
		if err != nil || e.link == "." {
			return e, errors.New("escaping runner archive link")
		}
	default:
		return e, errors.New("unsupported runner archive entry")
	}
	lower := strings.ToLower(name)
	for _, reserved := range []string{".runner", ".credentials", ".credentials_rsaparams", "_work", "_diag"} {
		if lower == reserved || strings.HasPrefix(lower, reserved+"/") {
			return e, errors.New("runner archive contains enrollment or job state")
		}
	}
	return e, nil
}

// Pin the exact opened archive before returning a bounded, fully validated plan.
// Link parents and hard links to non-regular entries are refused independent of
// archive ordering; extraction never follows an archive-created link.
func planProvisionArchive(source io.ReadSeeker, expected string) ([]provisionEntry, error) {
	return planRunnerArchive(source, expected, true)
}

func verifyRunnerDigest(source io.ReadSeeker, expected string) error {
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(source, provisionArchiveLimit+1))
	if err != nil || n > provisionArchiveLimit || hex.EncodeToString(hash.Sum(nil)) != expected {
		return errors.New("runner archive SHA-256 or size differs")
	}
	_, err = source.Seek(0, io.SeekStart)
	return err
}

func planRunnerArchive(source io.ReadSeeker, expected string, factory bool) ([]provisionEntry, error) {
	if err := verifyRunnerDigest(source, expected); err != nil {
		return nil, err
	}
	return planVerifiedArchive(source, factory)
}

func planVerifiedArchive(source io.ReadSeeker, factory bool) ([]provisionEntry, error) {
	return planVerifiedArchiveFor(source, factory, false)
}

func planVerifiedArchiveFor(source io.ReadSeeker, factory, caseInsensitive bool) ([]provisionEntry, error) {
	compressed, err := gzip.NewReader(source)
	if err != nil {
		return nil, errors.New("runner archive must be gzip")
	}
	defer func() { _ = compressed.Close() }()
	reader := tar.NewReader(compressed)
	entries := []provisionEntry{}
	names := map[string]byte{}
	var folded map[string]byte
	if caseInsensitive {
		folded = map[string]byte{}
	}
	var size int64
	for {
		h, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, errors.New("invalid runner archive")
		}
		e, err := provisionArchiveEntry(h)
		if err != nil {
			return nil, err
		}
		size += e.size
		if len(entries) >= provisionEntryLimit || size > provisionExtractLimit {
			return nil, errors.New("runner archive exceeds recipe bounds")
		}
		if _, duplicate := names[e.name]; duplicate {
			return nil, errors.New("duplicate runner archive path")
		}
		if caseInsensitive {
			lower := strings.ToLower(e.name)
			if _, duplicate := folded[lower]; duplicate {
				return nil, errors.New("duplicate runner archive path")
			}
			folded[lower] = e.kind
		}
		names[e.name] = e.kind
		entries = append(entries, e)
	}
	for _, e := range entries {
		for parent := path.Dir(e.name); parent != "."; parent = path.Dir(parent) {
			if kind, found := names[parent]; found && kind != tar.TypeDir {
				return nil, errors.New("runner archive parent is not a directory")
			}
			if caseInsensitive {
				if kind, found := folded[strings.ToLower(parent)]; found && kind != tar.TypeDir {
					return nil, errors.New("runner archive parent is not a directory")
				}
			}
		}
		if e.kind == tar.TypeLink && names[e.link] != tar.TypeReg {
			return nil, errors.New("runner archive hard link is not a regular file")
		}
	}
	required := []string{"bin/Runner.Listener", "run.sh", "config.sh"}
	if factory {
		required = append(required, "bin/installdependencies.sh")
	}
	for _, name := range required {
		if names[name] != tar.TypeReg {
			return nil, errors.New("runner archive lacks required official runner files")
		}
	}
	if n, err := io.Copy(io.Discard, io.LimitReader(compressed, 1<<20+1)); err != nil || n > 1<<20 {
		return nil, errors.New("runner archive checksum failed")
	}
	return entries, nil
}

func provisionParents(name string) []string {
	result := []string{"."}
	if name == "." {
		return result
	}
	prefix := ""
	for _, component := range strings.Split(name, "/") {
		prefix = path.Join(prefix, component)
		result = append(result, prefix)
	}
	return result
}

func extractRunnerArchive(runner *os.Root, source io.ReadSeeker, entries []provisionEntry) error {
	if _, err := source.Seek(0, io.SeekStart); err != nil {
		return err
	}
	compressed, err := gzip.NewReader(source)
	if err != nil {
		return err
	}
	defer func() { _ = compressed.Close() }()
	reader := tar.NewReader(compressed)
	for _, expected := range entries {
		header, err := reader.Next()
		if err != nil {
			return err
		}
		entry, err := provisionArchiveEntry(header)
		if err != nil || entry != expected {
			return errors.New("runner archive changed during preparation")
		}
		directory := path.Dir(entry.name)
		if entry.kind == tar.TypeDir {
			directory = entry.name
		}
		for _, prefix := range provisionParents(directory) {
			info, err := runner.Lstat(prefix)
			if errors.Is(err, fs.ErrNotExist) {
				if err = runner.Mkdir(prefix, 0755); err != nil {
					return err
				}
				info, err = runner.Lstat(prefix)
			}
			if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
				return errors.New("runner archive linked parent")
			}
		}
		if entry.kind != tar.TypeReg {
			continue
		} // All links are installed last.
		file, err := runner.OpenFile(entry.name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, entry.mode)
		if err != nil {
			return err
		}
		_, err = io.CopyN(file, reader, entry.size)
		if err = errors.Join(err, file.Close()); err != nil {
			return err
		}
	}
	if _, err := reader.Next(); !errors.Is(err, io.EOF) {
		return errors.New("runner archive gained entries")
	}
	for _, entry := range entries {
		switch entry.kind {
		case tar.TypeLink:
			err = runner.Link(entry.link, entry.name)
		case tar.TypeSymlink:
			// The validated normalized target is relative to the archive root. Convert
			// it back to a relative link from this entry's parent without guessing.
			err = runner.Symlink(relativeProvisionLink(entry.name, entry.link), entry.name)
		}
		if err != nil {
			return err
		}
	}
	return nil
}
func relativeProvisionLink(name, target string) string {
	parents := strings.Split(path.Dir(name), "/")
	if path.Dir(name) == "." {
		return target
	}
	return strings.Repeat("../", len(parents)) + target
}
