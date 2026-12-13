package imagefactory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

// The staging script writes this file; the read-only guest probe uses it.
const toolsMediaMarker, toolsMediaMarkerText = "bivouac-tools-media.txt", "HCSTOOLS"

func (r *record) toolsDisk() string {
	return filepath.Join(r.Workspace, "setup-private", "tools.vhdx")
}

func toolDiskBytes(tools []tool) uint64 {
	var bytes uint64
	for _, tool := range tools {
		bytes += tool.DiskGB << 30
	}
	return bytes
}

func toolsDiskCapacity(payload uint64) (uint64, error) {
	// Allow 512 MiB for GPT, NTFS metadata and copy slack, rounded to 32 MiB.
	const margin, alignment, limit = 512 << 20, 32 << 20, 33 << 30
	if payload == 0 || payload > limit-margin {
		return 0, errors.New("tools payload exceeds VHDX capacity bound")
	}
	return (payload + margin + alignment - 1) &^ (alignment - 1), nil
}

func stageToolsDisk(ctx context.Context, r *record, size uint64, layout string, expected []layoutFile, save func() error, create func(string, uint64) error, run func(context.Context, string, any, bool) ([]byte, error)) error {
	if err := r.intent("tools_create", save); err != nil {
		return err
	}
	if err := create(r.toolsDisk(), size); err != nil {
		return errors.New("owned tools VHDX creation failed")
	}
	// Both recovery targets must be durable before the staging helper starts.
	for _, intent := range []string{"tools_attach", "tools_access"} {
		if err := r.intent(intent, save); err != nil {
			return err
		}
	}
	inventory, err := json.Marshal(expected)
	if err != nil {
		return err
	}
	data := r.scriptData()
	data["layout"], data["expected"] = layout, string(inventory)
	out, err := run(ctx, nativeTool+stageTools, data, true)
	r.hostError("tools_stage", err)
	if err != nil {
		return fmt.Errorf("protected tools VHDX staging failed: %w", err)
	}
	var result struct {
		GUID string `json:"disk_guid"`
	}
	if json.Unmarshal(out, &result) != nil || !validGUID(result.GUID) {
		return errors.New("invalid tools GPT disk identity")
	}
	r.ToolsDiskGUID = result.GUID
	return nil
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
	// Every file the staged volume must hold, re-verified before it is detached.
	expected := []layoutFile{{Path: toolsMediaMarker, Size: int64(len(toolsMediaMarkerText)), SHA256: hashBytes([]byte(toolsMediaMarkerText))}}
	for _, t := range tools {
		path, err := acquireTool(ctx, cache, t, r)
		if err != nil {
			return fmt.Errorf("acquire %s: %w", t.Name, err)
		}
		record := t.ToolRecord
		if t.Kind == "vs-layout" {
			var files []layoutFile
			layout, record, files, err = ensureLayout(ctx, cache, path, t, r)
			if err != nil {
				return err
			}
			for _, f := range files {
				expected = append(expected, layoutFile{Path: "VS/" + f.Path, Size: f.Size, SHA256: f.SHA256})
			}
			payloadBytes += record.LayoutBytes
		} else {
			n, hash, err := copyPinned(ctx, path, filepath.Join(assets, t.File), t.PayloadSHA256, t.MaxBytes)
			if err != nil {
				return err
			}
			expected = append(expected, layoutFile{Path: t.File, Size: n, SHA256: hash})
			payloadBytes += uint64(n) // #nosec G115 -- copyPinned returns a checked nonnegative length on success.
		}
		if t.Name == "git" {
			if err := os.WriteFile(filepath.Join(assets, "git.inf"), []byte(gitINF), 0600); err != nil {
				return err
			}
			payloadBytes += uint64(len(gitINF))
			expected = append(expected, layoutFile{Path: "git.inf", Size: int64(len(gitINF)), SHA256: hashBytes([]byte(gitINF))})
		}
		records = append(records, record)
	}
	// IMAPI truncates UDF names to 127 characters, so stage the layout on NTFS.
	capacity, err := toolsDiskCapacity(payloadBytes)
	if err != nil {
		return err
	}
	// Reserve the media capacity, VHDX overhead, and the remaining child and flatten copies.
	mediaReserve := capacity + (64 << 20)
	required := mediaReserve + 2*(r.Manifest.Media.Image.TotalBytes+toolDiskBytes(tools)) + (5 << 30)
	space, err := admitRequiredSpace(c.ImageRoot, "tools_vhdx", mediaReserve, 0, required)
	r.SpaceChecks = append(r.SpaceChecks, space)
	if err != nil {
		return err
	}
	stageCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	if err := stageToolsDisk(stageCtx, r, capacity, layout, expected, r.save, createDynamicDisk, runHost); err != nil {
		return err
	}
	r.Manifest.Tools = records
	return nil
}
