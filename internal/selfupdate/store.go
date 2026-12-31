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
	"sort"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/state"
)

// Store persists update check metadata, rollback backups, and crash-recovery
// journals under separate files serialized by a directory lock so check writes
// can never race with or overwrite rollback metadata.
type Store struct {
	Dir string
	// The current CLI selects an immutable runtime by digest. The journal retains that selection for offline recovery.
	InstalledRuntimeSHA256 string
	Repair                 bool
	// replaceFn overrides file replacement in crash-injection tests.
	replaceFn func(src, dst string) (string, error)
}

// CheckStatus records the latest release metadata check (check.json).
type CheckStatus struct {
	CheckedAt        time.Time     `json:"checked_at,omitzero"`
	CurrentVersion   string        `json:"current_version,omitempty"`
	AvailableVersion string        `json:"available_version,omitempty"`
	Compatibility    Compatibility `json:"compatibility"`
	CheckError       string        `json:"check_error,omitempty"`
}

// BackupRecord describes the previous installed binaries saved before a swap (backup.json).
type BackupRecord struct {
	RuntimeSHA256  string            `json:"runtime_sha256,omitempty"`
	CrosvmContract int               `json:"crosvm_contract,omitempty"`
	Repair         bool              `json:"repair,omitempty"`
	ID             string            `json:"id"`
	Version        string            `json:"version"`
	SavedAt        time.Time         `json:"saved_at"`
	InstallDir     string            `json:"install_dir"`
	Files          map[string]string `json:"files"`           // pre-existing filename -> sha256
	Added          []string          `json:"added,omitempty"` // newly added companion filenames to remove on rollback
}

// Transaction journals an in-progress swap before mutating installDir so a
// crash or mid-swap error leaves verified originals reachable by Rollback.
type Transaction struct {
	Operation     string       `json:"operation"`
	TargetVersion string       `json:"target_version"`
	Backup        BackupRecord `json:"backup"`
	StartedAt     time.Time    `json:"started_at"`
}

// Status combines persisted check metadata, committed rollback backup, and any
// uncommitted crash-recovery transaction for display.
type Status struct {
	CheckStatus
	Backup    *BackupRecord `json:"backup,omitempty"`
	PendingTx *Transaction  `json:"pending_tx,omitempty"`
}

func (s Store) checkPath() string       { return filepath.Join(s.Dir, "check.json") }
func (s Store) backupPath() string      { return filepath.Join(s.Dir, "backup.json") }
func (s Store) transactionPath() string { return filepath.Join(s.Dir, "transaction.json") }
func (s Store) backupDir(id string) string {
	return filepath.Join(s.Dir, "backup-"+id)
}

func (s Store) acquireLock() (*control.Lock, error) {
	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return nil, err
	}
	return (control.Files{Dir: s.Dir}).Acquire()
}

func (s Store) replace(src, dst string) (string, error) {
	if s.replaceFn != nil {
		return s.replaceFn(src, dst)
	}
	return s.replaceFile(src, dst)
}

// Read loads combined check, backup, and pending transaction state.
func (s Store) Read() (Status, error) {
	var st Status
	chk, err := s.readCheck()
	if err != nil {
		return Status{}, err
	}
	st.CheckStatus = chk
	bak, err := s.readBackup()
	if err != nil {
		return Status{}, err
	}
	st.Backup = bak
	tx, err := s.readTransaction()
	if err != nil {
		return Status{}, err
	}
	st.PendingTx = tx
	return st, nil
}

func (s Store) readCheck() (CheckStatus, error) {
	b, err := state.ReadFile(s.checkPath())
	if errors.Is(err, os.ErrNotExist) {
		return CheckStatus{}, nil
	}
	if err != nil {
		return CheckStatus{}, err
	}
	var c CheckStatus
	if err := json.Unmarshal(b, &c); err != nil {
		return CheckStatus{}, errors.New("corrupt self-update check status file")
	}
	return c, nil
}

func (s Store) readBackup() (*BackupRecord, error) {
	b, err := state.ReadFile(s.backupPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var rec BackupRecord
	if err := json.Unmarshal(b, &rec); err != nil || rec.ID == "" || rec.InstallDir == "" {
		return nil, errors.New("corrupt self-update backup record")
	}
	return &rec, nil
}

func (s Store) readTransaction() (*Transaction, error) {
	b, err := state.ReadFile(s.transactionPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var tx Transaction
	if err := json.Unmarshal(b, &tx); err != nil || tx.Backup.ID == "" || tx.Backup.InstallDir == "" {
		return nil, errors.New("corrupt self-update transaction journal")
	}
	return &tx, nil
}

// PendingTransaction returns the active crash-recovery transaction, if any.
func (s Store) PendingTransaction() (*Transaction, error) {
	return s.readTransaction()
}

// SaveCheck persists release check metadata atomically under the store lock
// without touching backup.json or transaction.json.
func (s Store) SaveCheck(chk CheckStatus) error {
	lock, err := s.acquireLock()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	data, err := json.MarshalIndent(chk, "", "  ")
	if err != nil {
		return err
	}
	return state.WriteAtomic(s.checkPath(), append(data, '\n'), 0o600)
}

func (s Store) writeBackupLocked(rec BackupRecord) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return state.WriteAtomic(s.backupPath(), append(data, '\n'), 0o600)
}

func (s Store) writeTransactionLocked(tx Transaction) error {
	data, err := json.MarshalIndent(tx, "", "  ")
	if err != nil {
		return err
	}
	return state.WriteAtomic(s.transactionPath(), append(data, '\n'), 0o600)
}

// VerifyBackup checks that a rollback source (either an interrupted swap's
// transaction journal or the committed backup.json) exists and every backed-up
// file passes SHA-256 verification. Call before stopping a running daemon.
func (s Store) VerifyBackup() (BackupRecord, error) {
	lock, err := s.acquireLock()
	if err != nil {
		return BackupRecord{}, err
	}
	defer func() { _ = lock.Release() }()
	rec, _, err := s.loadVerifiedRollbackLocked()
	return rec, err
}

func (s Store) loadVerifiedRollbackLocked() (BackupRecord, bool, error) {
	tx, err := s.readTransaction()
	if err != nil {
		return BackupRecord{}, false, err
	}
	if tx != nil {
		if err := s.verifyBackupFiles(tx.Backup); err != nil {
			return BackupRecord{}, true, fmt.Errorf("interrupted update backup failed verification: %w", err)
		}
		return tx.Backup, true, nil
	}
	rec, err := s.readBackup()
	if err != nil {
		return BackupRecord{}, false, err
	}
	if rec == nil || len(rec.Files) == 0 || rec.InstallDir == "" {
		return BackupRecord{}, false, errors.New("no previous bivouac version is available for rollback")
	}
	if err := s.verifyBackupFiles(*rec); err != nil {
		return BackupRecord{}, false, err
	}
	return *rec, false, nil
}

func (s Store) verifyBackupFiles(rec BackupRecord) error {
	if rec.RuntimeSHA256 != "" && !validSHA256(rec.RuntimeSHA256) {
		return errors.New("invalid backup runtime digest")
	}
	if !validBackupID(rec.ID) {
		return errors.New("invalid backup identifier")
	}
	dir := s.backupDir(rec.ID)
	for name, wantDigest := range rec.Files {
		got, err := hashFile(filepath.Join(dir, name))
		if err != nil || got != wantDigest {
			return fmt.Errorf("backup file %s failed SHA-256 verification", name)
		}
	}
	return nil
}

// SwapFiles journals the operation and saves verified originals to a unique
// backup directory before mutating installDir. If any replacement fails
// mid-swap, it restores replaced files and removes newly added companions; if
// restoration itself fails, the journal and backup are retained for Rollback.
func (s Store) SwapFiles(currentVersion, targetVersion, stagedDir, installDir string, files []string) (BackupRecord, error) {
	if len(files) == 0 {
		return BackupRecord{}, errors.New("no files to install")
	}
	lock, err := s.acquireLock()
	if err != nil {
		return BackupRecord{}, err
	}
	defer func() { _ = lock.Release() }()

	if tx, err := s.readTransaction(); err != nil {
		return BackupRecord{}, err
	} else if tx != nil {
		return BackupRecord{}, errors.New("an interrupted bivouac update is pending recovery; run `bivouac update rollback` first")
	}

	// Verify every staged source and confirm installDir exists before mutating anything.
	if info, err := os.Stat(installDir); err != nil || !info.IsDir() {
		return BackupRecord{}, fmt.Errorf("install directory %s is not accessible", installDir)
	}
	for _, name := range files {
		if _, err := hashFile(filepath.Join(stagedDir, name)); err != nil {
			return BackupRecord{}, fmt.Errorf("staged file %s invalid: %w", name, err)
		}
	}

	prevBackup, err := s.readBackup()
	if err != nil {
		return BackupRecord{}, err
	}

	var idBytes [8]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return BackupRecord{}, err
	}
	id := hex.EncodeToString(idBytes[:])
	backupDir := s.backupDir(id)
	if err := os.Mkdir(backupDir, 0o700); err != nil {
		return BackupRecord{}, err
	}
	keepBackup := false
	defer func() {
		if !keepBackup {
			_ = os.RemoveAll(backupDir)
		}
	}()

	rec := BackupRecord{
		RuntimeSHA256:  s.InstalledRuntimeSHA256,
		Repair:         s.Repair,
		CrosvmContract: CrosvmContract,
		ID:             id,
		Version:        currentVersion,
		SavedAt:        time.Now().UTC(),
		InstallDir:     installDir,
		Files:          make(map[string]string, len(files)),
	}
	for _, name := range files {
		src := filepath.Join(installDir, name)
		digest, err := hashFile(src)
		if errors.Is(err, os.ErrNotExist) {
			rec.Added = append(rec.Added, name)
			continue
		}
		if err != nil {
			return BackupRecord{}, fmt.Errorf("inspect existing %s: %w", name, err)
		}
		if err := copyFileAtomic(src, filepath.Join(backupDir, name)); err != nil {
			return BackupRecord{}, fmt.Errorf("backup %s: %w", name, err)
		}
		rec.Files[name] = digest
	}
	if len(rec.Files) == 0 {
		return BackupRecord{}, fmt.Errorf("no existing bivouac binary found in %s", installDir)
	}

	// Commit crash-recovery journal BEFORE mutating installDir.
	tx := Transaction{
		Operation:     "apply",
		TargetVersion: targetVersion,
		Backup:        rec,
		StartedAt:     time.Now().UTC(),
	}
	if err := s.writeTransactionLocked(tx); err != nil {
		return BackupRecord{}, fmt.Errorf("journal update transaction: %w", err)
	}
	keepBackup = true // From here on, keep backupDir until restore succeeds or a later backup commits.

	var replaced []string
	var added []string
	var prevTemp []string
	for _, name := range files {
		src := filepath.Join(stagedDir, name)
		dst := filepath.Join(installDir, name)
		moved, err := s.replace(src, dst)
		if err != nil {
			for _, p := range prevTemp {
				_ = os.Remove(p)
			}
			var undoErrs []error
			for _, done := range replaced {
				if _, existed := rec.Files[done]; existed {
					if m, rErr := s.replace(filepath.Join(backupDir, done), filepath.Join(installDir, done)); rErr != nil {
						undoErrs = append(undoErrs, fmt.Errorf("restore %s: %w", done, rErr))
					} else if m != "" {
						_ = os.Remove(m)
					}
				}
			}
			for _, done := range added {
				if rErr := os.Remove(filepath.Join(installDir, done)); rErr != nil && !errors.Is(rErr, os.ErrNotExist) {
					undoErrs = append(undoErrs, fmt.Errorf("remove added %s: %w", done, rErr))
				}
			}
			if len(undoErrs) == 0 {
				_ = os.Remove(s.transactionPath())
				keepBackup = false
				return BackupRecord{}, fmt.Errorf("install %s: %w", name, err)
			}
			// Restoration failed midway: retain transaction.json and backupDir so `bivouac update rollback` can finish recovery.
			return BackupRecord{}, fmt.Errorf("install %s failed (%w) and automatic restore was incomplete (%w); run `bivouac update rollback`", name, err, errors.Join(undoErrs...))
		}
		if moved != "" {
			prevTemp = append(prevTemp, moved)
		}
		if _, existed := rec.Files[name]; existed {
			replaced = append(replaced, name)
		} else {
			added = append(added, name)
		}
	}
	for _, p := range prevTemp {
		_ = os.Remove(p)
	}

	// Commit backup.json BEFORE removing transaction.json or the previous backup directory.
	if err := s.writeBackupLocked(rec); err != nil {
		return rec, fmt.Errorf("commit rollback backup metadata (originals retained in journal): %w", err)
	}
	_ = os.Remove(s.transactionPath())
	if prevBackup != nil && prevBackup.ID != "" && prevBackup.ID != rec.ID && validBackupID(prevBackup.ID) {
		_ = os.RemoveAll(s.backupDir(prevBackup.ID))
	}
	return rec, nil
}

// Rollback restores previously backed-up binaries (or recovers an interrupted
// transaction) after verifying every backup file's SHA-256. Newly added
// companions recorded in Added are removed. A transaction journal is written
// before the first mutation so a mid-rollback failure stays pending and
// blocks daemon startup until rollback completes.
func (s Store) Rollback() (BackupRecord, error) {
	lock, err := s.acquireLock()
	if err != nil {
		return BackupRecord{}, err
	}
	defer func() { _ = lock.Release() }()

	rec, fromTx, err := s.loadVerifiedRollbackLocked()
	if err != nil {
		return BackupRecord{}, err
	}
	if !fromTx {
		tx := Transaction{
			Operation:     "rollback",
			TargetVersion: rec.Version,
			Backup:        rec,
			StartedAt:     time.Now().UTC(),
		}
		if err := s.writeTransactionLocked(tx); err != nil {
			return BackupRecord{}, fmt.Errorf("journal rollback transaction: %w", err)
		}
	}
	backupDir := s.backupDir(rec.ID)

	names := make([]string, 0, len(rec.Files))
	for name := range rec.Files {
		names = append(names, name)
	}
	sort.Strings(names)

	var prevTemp []string
	for _, name := range names {
		moved, err := s.replace(filepath.Join(backupDir, name), filepath.Join(rec.InstallDir, name))
		if err != nil {
			for _, p := range prevTemp {
				_ = os.Remove(p)
			}
			return BackupRecord{}, fmt.Errorf("restore %s: %w", name, err)
		}
		if moved != "" {
			prevTemp = append(prevTemp, moved)
		}
	}
	for _, name := range rec.Added {
		if err := os.Remove(filepath.Join(rec.InstallDir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return BackupRecord{}, fmt.Errorf("remove added companion %s: %w", name, err)
		}
	}
	for _, p := range prevTemp {
		_ = os.Remove(p)
	}
	_ = os.Remove(s.transactionPath())
	committed, _ := s.readBackup()
	if committed == nil || committed.ID != rec.ID {
		_ = os.RemoveAll(backupDir)
	}
	return rec, nil
}

func validBackupID(id string) bool {
	return len(id) == 16 && strings.Trim(id, "0123456789abcdef") == ""
}

func copyFileAtomic(src, dst string) error {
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
	if err := os.Chmod(tmp, 0o755); err != nil { // #nosec G302 -- Installed host and companion binaries must be executable.
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// replaceFile copies src to a sibling temp file and renames it into place.
func (s Store) replaceFile(src, dst string) (string, error) {
	dir := filepath.Dir(dst)
	var token [6]byte
	if _, err := rand.Read(token[:]); err != nil {
		return "", err
	}
	suffix := hex.EncodeToString(token[:])
	staged := filepath.Join(dir, ".bivouac-next-"+suffix)
	if err := copyFileAtomic(src, staged); err != nil {
		return "", err
	}
	return s.installStaged(staged, dst, suffix)
}
