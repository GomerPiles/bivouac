package runner

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/state"
)

// Store is private to one provider. Only a disposable guest on that provider
// can qualify a download. Never put executable inputs in the job-facing cache.
type Store struct {
	Dir    string
	Target Target
}

type release struct {
	Archive
	ScheduleKnown bool      `json:"schedule_known,omitempty"`
	RegisterUntil time.Time `json:"register_until,omitzero"`
	RunUntil      time.Time `json:"run_until,omitzero"`
}

func (r release) expired(now time.Time) bool {
	return (!r.RegisterUntil.IsZero() && !now.Before(r.RegisterUntil)) ||
		(!r.RunUntil.IsZero() && !now.Before(r.RunUntil))
}

type manifest struct {
	NeedsHelper    bool      `json:"needs_helper,omitempty"`
	Requested      time.Time `json:"requested,omitzero"`
	Current        release   `json:"current,omitzero"`
	Previous       release   `json:"previous,omitzero"`
	Pending        release   `json:"pending,omitzero"`
	Pin            string    `json:"pin,omitempty"`
	Checked        time.Time `json:"checked,omitzero"`
	Retry          time.Time `json:"retry,omitzero"`
	CheckFailed    bool      `json:"check_failed,omitempty"`
	ScheduleFailed bool      `json:"schedule_failed,omitempty"`
}

func (s *Store) path(digest string) string {
	ext := ".tar.gz"
	if s.Target == "win-x64" {
		ext = ".zip"
	}
	return filepath.Join(s.Dir, digest+ext)
}

func (s *Store) read() (manifest, error) {
	var m manifest
	if !ValidTarget(s.Target) || !filepath.IsAbs(s.Dir) {
		return m, errors.New("invalid runner store")
	}
	b, err := state.ReadFile(filepath.Join(s.Dir, "versions.json"))
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return m, err
	}
	if json.Unmarshal(b, &m) != nil || (m.Pin != "" && !ValidVersion(m.Pin)) {
		return manifest{}, errors.New("invalid runner version manifest")
	}
	for _, r := range []release{m.Current, m.Previous, m.Pending} {
		if r != (release{}) && (!ValidVersion(r.Version) || !validAsset(r.Size, r.SHA256)) {
			return manifest{}, errors.New("invalid runner release metadata")
		}
	}
	return m, nil
}

// The daemon and manual commands share a short publication lock. Network
// operations and guest boots never hold it.
func (s *Store) edit(change func(*manifest) error) error {
	if err := os.MkdirAll(s.Dir, 0700); err != nil {
		return err
	}
	lock, err := (control.Files{Dir: s.Dir}).Acquire()
	if err != nil {
		return fmt.Errorf("lock runner version store: %w", err)
	}
	defer func() { _ = lock.Release() }()
	m, err := s.read()
	if err != nil {
		return err
	}
	if err = change(&m); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return state.WriteAtomic(filepath.Join(s.Dir, "versions.json"), data, 0600)
}

// Active returns an empty archive only during initial bootstrap, when the
// configured runner is still available. Never fall back to it after retirement.
func (s *Store) Active() (Archive, error) {
	m, err := s.read()
	if err != nil {
		return Archive{}, err
	}
	if m.Current.expired(time.Now()) {
		return Archive{}, errors.New("runner retired by GitHub")
	}
	if m.Current.Version == "" {
		if m.Pin != "" {
			return Archive{}, errors.New("pinned runner awaits guest validation")
		}
		return Archive{}, nil
	}
	a := m.Current.Archive
	a.Path = s.path(a.SHA256)
	if !regular(a) {
		return Archive{}, errors.New("active runner archive is missing or damaged")
	}
	return a, nil
}

func regular(a Archive) bool {
	fi, err := os.Lstat(a.Path)
	return err == nil && fi.Mode().IsRegular() && fi.Size() == a.Size
}

func verified(a Archive) bool {
	if !regular(a) {
		return false
	}
	f, err := os.Open(a.Path)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(f, a.Size+1))
	return err == nil && n == a.Size && hex.EncodeToString(h.Sum(nil)) == a.SHA256
}

// Seed records an archive already tested by first-time setup. A hard link
// avoids a duplicate download, disk allocation and validation boot. Removing
// an old store entry leaves the configured bootstrap file in place.
func (s *Store) Seed(a Archive) error {
	if !ValidVersion(a.Version) || !validAsset(a.Size, a.SHA256) || !verified(a) {
		return errors.New("invalid bootstrap runner archive")
	}
	return s.edit(func(m *manifest) error {
		if *m != (manifest{}) {
			return errors.New("runner versions already configured")
		}
		dest := s.path(a.SHA256)
		if err := os.Link(a.Path, dest); err != nil {
			if err := copySeed(a, dest); err != nil {
				return err
			}
		}
		m.Current = release{Archive: a}
		return nil
	})
}

func copySeed(a Archive, dest string) error {
	path := a.Path
	a.Path = dest
	if verified(a) {
		return nil
	}
	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, io.LimitReader(in, a.Size+1))
	if err = errors.Join(err, out.Sync(), out.Close()); err != nil || !verified(a) {
		return errors.Join(err, errors.New("cannot verify copied bootstrap runner"), os.Remove(dest))
	}
	return nil
}

// RequestUpdate leaves authentication to the running manager. In particular,
// a remote shell may lack access to the login session's credential store.
func (s *Store) RequestUpdate() error {
	return s.edit(func(m *manifest) error {
		m.Requested = time.Now().UTC()
		return nil
	})
}

func (s *Store) UpdateRequested() bool {
	m, err := s.read()
	return err == nil && !m.Requested.IsZero()
}

func (s *Store) ScheduleUnavailable() bool {
	m, err := s.read()
	return err != nil || m.ScheduleFailed
}

func (s *Store) Candidate() (Archive, error) {
	m, err := s.read()
	if err != nil {
		return Archive{}, err
	}
	if m.Pending.Version == "" || m.NeedsHelper || m.Pending.expired(time.Now()) || time.Now().Before(m.Retry) {
		return Archive{}, nil
	}
	a := m.Pending.Archive
	a.Path = s.path(a.SHA256)
	if !regular(a) {
		return Archive{}, errors.New("pending runner archive is missing or damaged, run bivouac runner update")
	}
	return a, nil
}

// Validated applies only to the exact candidate tested. A pin, rollback or
// newer release during the boot takes precedence.
func (s *Store) Validated(a Archive, result error) error {
	return s.edit(func(m *manifest) error {
		if m.Pending.SHA256 != a.SHA256 || m.Pending.Version != a.Version || m.Pending.Version == "" {
			return errors.New("runner candidate changed during validation")
		}
		if result != nil {
			if errors.As(result, &IncompatibleHelper{}) {
				m.NeedsHelper = true
				return nil
			}
			delay := 10 * time.Minute
			if IsInvalid(result) {
				delay = 6 * time.Hour
			}
			m.Retry = time.Now().Add(delay)
			return nil
		}
		if m.Pending.expired(time.Now()) {
			return errors.New("candidate expired during validation")
		}
		m.Previous, m.Current, m.Pending = m.Current, m.Pending, release{}
		m.Retry = time.Time{}
		return nil
	})
}

func (s *Store) Rollback() error {
	before, err := s.read()
	if err != nil {
		return err
	}
	a := before.Previous.Archive
	a.Path = s.path(a.SHA256)
	if a.Version == "" || !before.Previous.ScheduleKnown || before.Previous.expired(time.Now()) || !verified(a) {
		return errors.New("no verified previous runner available for rollback")
	}
	return s.edit(func(m *manifest) error {
		if m.Previous.SHA256 != a.SHA256 || !m.Previous.ScheduleKnown || m.Previous.expired(time.Now()) {
			return errors.New("previous runner changed or retired")
		}
		m.Current, m.Previous, m.Pending = m.Previous, m.Current, release{}
		m.Pin = m.Current.Version
		m.NeedsHelper = false
		m.Retry = time.Time{}
		return nil
	})
}

func (s *Store) Status() (string, error) {
	text, _, err := s.Health()
	return text, err
}

func (s *Store) Health() (string, bool, error) {
	m, err := s.read()
	if err != nil {
		return "", false, err
	}
	v := m.Current.Version
	if v == "" {
		v = "configured runner"
	}
	policy := "automatic"
	if m.Pin != "" {
		policy = "pinned " + m.Pin
	}
	parts := []string{string(s.Target), v, policy}
	if !m.Requested.IsZero() {
		parts = append(parts, "update queued")
	}
	if m.Previous.Version != "" {
		parts = append(parts, "previous "+m.Previous.Version)
	}
	pendingProblem := false
	switch {
	case m.NeedsHelper:
		parts = append(parts, (IncompatibleHelper{}).Error())
		pendingProblem = true
	case m.Pending.expired(time.Now()):
		parts = append(parts, "pending "+m.Pending.Version+" retired")
		pendingProblem = true
	case m.Pending.Version != "":
		parts = append(parts, "awaiting guest validation "+m.Pending.Version)
		if _, err := s.Candidate(); err != nil {
			parts = append(parts, err.Error())
			pendingProblem = true
		}
		if time.Now().Before(m.Retry) {
			parts = append(parts, "validation failed, retry "+m.Retry.Format(time.RFC3339))
		}
	}
	if !m.Checked.IsZero() {
		parts = append(parts, "checked "+m.Checked.Format(time.RFC3339))
	}
	if m.CheckFailed {
		parts = append(parts, "update check failed")
	}
	if m.ScheduleFailed {
		parts = append(parts, "retirement check unavailable")
	}
	if !m.Current.RegisterUntil.IsZero() {
		parts = append(parts, "registration ends "+m.Current.RegisterUntil.Format(time.RFC3339))
	}
	if !m.Current.RunUntil.IsZero() {
		parts = append(parts, "job eligibility ends "+m.Current.RunUntil.Format(time.RFC3339))
	}
	warn := pendingProblem || m.ScheduleFailed || m.CheckFailed || !m.Retry.IsZero() || m.Current.expired(time.Now().Add(7*24*time.Hour))
	if _, err := s.Active(); err != nil {
		warn = true
		parts = append(parts, "paused: "+err.Error())
	}
	return strings.Join(parts, ", "), warn, nil
}

// Collect runs under the admission lock. Retain the archives selected by
// running guests even after multiple promotions have displaced them.
func (s *Store) Collect(inUse ...string) error {
	if _, err := os.Stat(s.Dir); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	lock, err := (control.Files{Dir: s.Dir}).Acquire()
	if err != nil {
		return err
	}
	defer func() { _ = lock.Release() }()
	m, err := s.read()
	if err != nil {
		return err
	}
	files, err := os.ReadDir(s.Dir)
	if err != nil {
		return err
	}
	for _, f := range files {
		if suffix, ok := strings.CutPrefix(f.Name(), ".download-"); ok && suffix != "" && strings.Trim(suffix, "0123456789") == "" {
			if info, err := f.Info(); err == nil && info.Mode().IsRegular() && time.Since(info.ModTime()) > time.Hour {
				if err := os.Remove(filepath.Join(s.Dir, f.Name())); err != nil && !errors.Is(err, os.ErrNotExist) {
					return err
				}
			}
			continue
		}
		digest, _, _ := strings.Cut(f.Name(), ".")
		if !validAsset(1, digest) || f.Name() != filepath.Base(s.path(digest)) || !f.Type().IsRegular() {
			continue
		}
		if digest != m.Current.SHA256 && digest != m.Previous.SHA256 && digest != m.Pending.SHA256 && !slices.Contains(inUse, digest) {
			if err := os.Remove(s.path(digest)); err != nil {
				return fmt.Errorf("remove unused runner archive: %w", err)
			}
		}
	}
	return nil
}
