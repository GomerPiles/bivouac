package imagefactory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/GomerPiles/bivouac/internal/winhost"
)

const gitINF = "[Setup]\r\nDir=C:\\Program Files\\Git\r\nPathOption=Cmd\r\n"

const checkToolSignature = `$ErrorActionPreference='Stop'
$data=[Console]::In.ReadToEnd() | ConvertFrom-Json
$sig=Get-AuthenticodeSignature -LiteralPath $data.path
if($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -cne $data.signer){exit 1}
`

func ensureToolDirectory(path string) error {
	if err := newProtectedDirectory(path); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if err := winhost.CheckProtected(path); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() {
		return errors.New("tool cache directory unavailable")
	}
	return nil
}

func downloadTool(ctx context.Context, dest string, t tool) error {
	if !validToolPayloadURL(t.URL) {
		return errors.New("invalid catalog payload URL")
	}
	client := &http.Client{
		Timeout: 5 * time.Minute,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if req.URL.Scheme != "https" || req.URL.User != nil || len(via) >= 8 {
				return errors.New("tool download redirect refused")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, t.URL, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil {
		return errors.New("invalid catalog payload request")
	}
	res, err := client.Do(req)
	if err != nil {
		return errors.New("catalog payload download failed")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK || res.ContentLength > t.MaxBytes {
		return errors.New("catalog payload HTTP status or size refused")
	}
	temp, err := os.CreateTemp(filepath.Dir(dest), ".download-*.tmp")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(temp.Name()) }()
	hash := sha256.New()
	n, copyErr := copyContext(ctx, io.MultiWriter(temp, hash), res.Body, t.MaxBytes)
	err = errors.Join(copyErr, temp.Sync(), temp.Close())
	if err != nil || n == 0 || hex.EncodeToString(hash.Sum(nil)) != t.PayloadSHA256 {
		return errors.New("catalog payload download size or SHA-256 mismatch")
	}
	if err := protect(filepath.Dir(dest), temp.Name(), false); err != nil {
		return err
	}
	return os.Rename(temp.Name(), dest)
}

func acquireTool(ctx context.Context, cache string, t tool, r *record) (string, error) {
	dir := filepath.Join(cache, t.PayloadSHA256)
	if err := ensureToolDirectory(dir); err != nil {
		return "", err
	}
	path := filepath.Join(dir, t.File)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if err := downloadTool(ctx, path, t); err != nil {
			return "", err
		}
	}
	if err := winhost.CheckProtected(path); err != nil {
		return "", err
	}
	f, err := openReadOnlyPinned(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	hash, err := hashReader(ctx, f, t.MaxBytes)
	if err != nil || hash != t.PayloadSHA256 {
		return "", errors.New("cached catalog payload SHA-256 mismatch")
	}
	if t.Signer != "" {
		checkCtx, cancel := context.WithTimeout(ctx, time.Minute)
		defer cancel()
		data := r.scriptData()
		data["path"], data["signer"] = path, t.Signer
		if _, err := runHost(checkCtx, checkToolSignature, data, false); err != nil {
			return "", errors.New("catalog payload Authenticode verification failed")
		}
	}
	return path, nil
}

func (r *record) toolsISO() string {
	return filepath.Join(r.Workspace, "setup-private", "tools.iso")
}

func prepareToolsMedia(ctx context.Context, c Config, r *record, tools []tool) error {
	if len(tools) == 0 {
		return nil
	}
	cache := filepath.Join(c.ImageRoot, ".tools")
	if err := ensureToolDirectory(cache); err != nil {
		return err
	}
	lock, err := lockWorkspace(cache)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	assets := filepath.Join(r.Workspace, "tool-assets")
	if err := newProtectedDirectory(assets); err != nil {
		return err
	}
	var records []ToolRecord
	var payloadBytes uint64
	var layout string
	for _, t := range tools {
		path, err := acquireTool(ctx, cache, t, r)
		if err != nil {
			return fmt.Errorf("acquire %s: %w", t.Name, err)
		}
		record := t.ToolRecord
		if t.Kind == "vs-layout" {
			layout, record, err = ensureLayout(ctx, cache, path, t, r)
			if err != nil {
				return err
			}
			payloadBytes += record.LayoutBytes
		} else {
			n, _, err := copyPinned(ctx, path, filepath.Join(assets, t.File), t.PayloadSHA256, t.MaxBytes)
			if err != nil {
				return err
			}
			payloadBytes += uint64(n) // #nosec G115 -- copyPinned returns a checked nonnegative length on success.
		}
		if t.Name == "git" {
			if err := os.WriteFile(filepath.Join(assets, "git.inf"), []byte(gitINF), 0600); err != nil {
				return err
			}
		}
		records = append(records, record)
	}
	// Two expanded disk copies remain (child growth and final flatten).
	mediaLimit := payloadBytes + (512 << 20)
	required := mediaLimit + 2*(r.Manifest.Media.Image.TotalBytes+toolDiskBytes(tools)) + (5 << 30)
	space, err := admitRequiredSpace(c.ImageRoot, "tools_iso", mediaLimit, 0, required)
	r.SpaceChecks = append(r.SpaceChecks, space)
	if err != nil {
		return err
	}
	data := r.scriptData()
	data["assets"], data["layout"], data["destination"] = assets, layout, r.toolsISO()
	data["media_blocks"] = fmt.Sprint(mediaLimit >> 11)
	isoCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	if _, err := runHost(isoCtx, makeISO, data, false); err != nil {
		return fmt.Errorf("protected tools UDF ISO creation failed: %w", err)
	}
	r.Manifest.Tools = records
	return nil
}
