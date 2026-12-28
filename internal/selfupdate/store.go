package selfupdate

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/GomerPiles/bivouac/internal/state"
)

// Store persists update check status and the previous-version backup needed
// for offline rollback.
type Store struct {
	Dir string
}

// Status records the latest update check and rollback availability.
type Status struct {
	CheckedAt        time.Time     `json:"checked_at,omitzero"`
	CurrentVersion   string        `json:"current_version,omitempty"`
	AvailableVersion string        `json:"available_version,omitempty"`
	Compatibility    Compatibility `json:"compatibility"`
	CheckError       string        `json:"check_error,omitempty"`
	Backup           *BackupRecord `json:"backup,omitempty"`
}

// BackupRecord describes the previous installed binaries saved before a swap.
type BackupRecord struct {
	Version    string            `json:"version"`
	SavedAt    time.Time         `json:"saved_at"`
	InstallDir string            `json:"install_dir"`
	Files      map[string]string `json:"files"` // filename -> sha256
}

func (s Store) statusPath() string { return filepath.Join(s.Dir, "status.json") }
func (s Store) backupDir() string  { return filepath.Join(s.Dir, "backup") }

// Read loads persisted status; returns an empty Status if none exists yet.
func (s Store) Read() (Status, error) {
	b, err := state.ReadFile(s.statusPath())
	if errors.Is(err, os.ErrNotExist) {
		return Status{}, nil
	}
	if err != nil {
		return Status{}, err
	}
	var st Status
	if err := json.Unmarshal(b, &st); err != nil {
		return Status{}, errors.New("corrupt self-update status file")
	}
	return st, nil
}

// Write persists status atomically.
func (s Store) Write(st Status) error {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return state.WriteAtomic(s.statusPath(), append(data, '\n'), 0o600)
}

// SwapFiles backs up existing files in installDir into the store's backup
// directory, then atomically replaces each file from stagedDir. If replacing
// any file fails, already-replaced files are restored from the backup.
func (s Store) SwapFiles(currentVersion, stagedDir, installDir string, files []string) (BackupRecord, error) {
	if len(files) == 0 {
		return BackupRecord{}, errors.New("no files to install")
	}
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return BackupRecord{}, err
	}
	// Verify every staged source before mutating anything.
	for _, name := range files {
		if _, err := hashFile(filepath.Join(stagedDir, name)); err != nil {
			return BackupRecord{}, fmt.Errorf("staged file %s invalid: %w", name, err)
		}
	}

	tmpBackup, err := os.MkdirTemp(s.Dir, ".backup-*")
	if err != nil {
		return BackupRecord{}, err
	}
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.RemoveAll(tmpBackup)
		}
	}()

	rec := BackupRecord{
		Version:    currentVersion,
		SavedAt:    time.Now().UTC(),
		InstallDir: installDir,
		Files:      make(map[string]string, len(files)),
	}
	for _, name := range files {
		src := filepath.Join(installDir, name)
		digest, err := hashFile(src)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return BackupRecord{}, fmt.Errorf("inspect existing %s: %w", name, err)
		}
		if err := copyFileAtomic(src, filepath.Join(tmpBackup, name), 0o755); err != nil {
			return BackupRecord{}, fmt.Errorf("backup %s: %w", name, err)
		}
		rec.Files[name] = digest
	}

	// Install staged files into installDir. Track replaced files so we can undo on error.
	var replaced []string
	var prevTemp []string
	for _, name := range files {
		src := filepath.Join(stagedDir, name)
		dst := filepath.Join(installDir, name)
		moved, err := replaceFile(src, dst)
		if err != nil {
			for _, p := range prevTemp {
				_ = os.Remove(p)
			}
			for _, done := range replaced {
				if _, existed := rec.Files[done]; existed {
					_, _ = replaceFile(filepath.Join(tmpBackup, done), filepath.Join(installDir, done))
				}
			}
			return BackupRecord{}, fmt.Errorf("install %s: %w", name, err)
		}
		if moved != "" {
			prevTemp = append(prevTemp, moved)
		}
		replaced = append(replaced, name)
	}
	for _, p := range prevTemp {
		_ = os.Remove(p)
	}

	// Commit backup directory.
	oldBackup := s.backupDir()
	_ = os.RemoveAll(oldBackup)
	if err := os.Rename(tmpBackup, oldBackup); err != nil {
		return rec, fmt.Errorf("commit rollback backup: %w", err)
	}
	keepTmp = true
	return rec, nil
}

// Rollback restores previously backed-up binaries into their original InstallDir
// after verifying every backup file's SHA-256 against the recorded BackupRecord.
func (s Store) Rollback() (BackupRecord, error) {
	st, err := s.Read()
	if err != nil {
		return BackupRecord{}, err
	}
	if st.Backup == nil || len(st.Backup.Files) == 0 || st.Backup.InstallDir == "" {
		return BackupRecord{}, errors.New("no previous bivouac version is available for rollback")
	}
	rec := *st.Backup
	backupDir := s.backupDir()
	for name, wantDigest := range rec.Files {
		got, err := hashFile(filepath.Join(backupDir, name))
		if err != nil || got != wantDigest {
			return BackupRecord{}, fmt.Errorf("backup file %s failed SHA-256 verification", name)
		}
	}
	var prevTemp []string
	for name := range rec.Files {
		moved, err := replaceFile(filepath.Join(backupDir, name), filepath.Join(rec.InstallDir, name))
		if err != nil {
			return BackupRecord{}, fmt.Errorf("restore %s: %w", name, err)
		}
		if moved != "" {
			prevTemp = append(prevTemp, moved)
		}
	}
	for _, p := range prevTemp {
		_ = os.Remove(p)
	}
	return rec, nil
}

func copyFileAtomic(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.CreateTemp(filepath.Dir(dst), ".bivouac-copy-*")
	if err != nil {
		return err
	}
	tmp := out.Name()
	_, err = io.Copy(out, in)
	if err == nil {
		err = out.Sync()
	}
	if err = errors.Join(err, out.Close()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// replaceFile copies src to a sibling temp file in dst's directory and renames
// it into place. On Windows where renaming over a running binary can fail, it
// renames dst aside first and returns that temporary path for best-effort cleanup.
func replaceFile(src, dst string) (string, error) {
	dir := filepath.Dir(dst)
	var token [6]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", err
	}
	staged := filepath.Join(dir, ".bivouac-next-"+hex.EncodeToString(token[:]))
	if err := copyFileAtomic(src, staged, 0o755); err != nil {
		return "", err
	}
	if err := os.Rename(staged, dst); err == nil {
		return "", nil
	}
	// Fallback for platforms (Windows) that disallow overwriting an active executable.
	aside := filepath.Join(dir, ".bivouac-prev-"+hex.EncodeToString(token[:]))
	if err := os.Rename(dst, aside); err != nil {
		_ = os.Remove(staged)
		return "", err
	}
	if err := os.Rename(staged, dst); err != nil {
		_ = os.Rename(aside, dst)
		_ = os.Remove(staged)
		return "", err
	}
	return aside, nil
}
