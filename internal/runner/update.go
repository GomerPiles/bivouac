package runner

import (
	"context"
	"errors"
	"os"
	"time"
)

// Refresh respects the saved pin unless the caller selects an exact release
// or "auto". A failed download never changes a working selection or pin.
func (s *Store) Refresh(ctx context.Context, source Source, pin string) error {
	before, err := s.read()
	if err != nil {
		return err
	}
	version := pin
	switch pin {
	case "":
		version = before.Pin
	case "auto":
		version = ""
	default:
		if !ValidVersion(pin) {
			return errors.New("expected a stable runner version like 2.340.0")
		}
	}
	if err = os.MkdirAll(s.Dir, 0700); err != nil {
		return err
	}
	a, checkErr := source.Resolve(ctx, s.Target, version)
	var staged string
	if checkErr == nil {
		staged, checkErr = s.download(ctx, source, a)
		if staged != "" {
			defer func() { _ = os.Remove(staged) }()
		}
	}
	// Check cutoffs even if discovery or download failed. Preserve previously
	// observed deadlines through an outage or missing schedule permission.
	type dates struct {
		registration, runtime time.Time
		err                   error
	}
	schedules := map[string]dates{}
	for _, v := range []string{before.Current.Version, before.Previous.Version, before.Pending.Version, a.Version} {
		if _, ok := schedules[v]; ok || v == "" {
			continue
		}
		reg, run, err := source.Schedule(ctx, v)
		schedules[v] = dates{reg, run, err}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	err = s.edit(func(m *manifest) error {
		if m.Pin != before.Pin || m.Checked != before.Checked {
			return errors.New("runner settings changed during update, retry")
		}
		now := time.Now().UTC()
		m.Checked = now
		m.CheckFailed = checkErr != nil
		m.ScheduleFailed = false
		updateDates := func(r *release) {
			if r.Version == "" {
				return
			}
			d, ok := schedules[r.Version]
			if !ok || d.err != nil {
				m.ScheduleFailed = true
				return
			}
			r.RegisterUntil, r.RunUntil = d.registration, d.runtime
		}
		updateDates(&m.Current)
		updateDates(&m.Previous)
		updateDates(&m.Pending)
		if m.CheckFailed {
			return nil
		}
		next := release{Archive: a}
		for _, known := range []release{m.Current, m.Previous, m.Pending} {
			if known.Version != a.Version {
				continue
			}
			if known.SHA256 != a.SHA256 || known.Size != a.Size {
				checkErr = errors.New("published runner changed for the same version")
				m.CheckFailed = true
				return nil
			}
			next = known
		}
		updateDates(&next)
		if next.expired(now) {
			m.CheckFailed = true
			checkErr = errors.New("GitHub has retired the requested runner")
			return nil
		}
		if staged != "" {
			if err := os.Rename(staged, s.path(a.SHA256)); err != nil {
				return err
			}
		} else {
			local := a
			local.Path = s.path(a.SHA256)
			if !regular(local) {
				return errors.New("runner archive removed during update, retry")
			}
		}
		m.Pin = version
		if next.SHA256 == m.Current.SHA256 {
			m.Pending = release{}
			m.Retry = time.Time{}
		} else {
			if m.Pending.SHA256 != next.SHA256 || pin != "" {
				m.Retry = time.Time{}
			}
			m.Pending = next
		}
		return nil
	})
	return errors.Join(err, checkErr)
}

func (s *Store) download(ctx context.Context, source Source, a Archive) (string, error) {
	a.Path = s.path(a.SHA256)
	if verified(a) {
		return "", nil
	}
	f, err := os.CreateTemp(s.Dir, ".download-*")
	if err != nil {
		return "", err
	}
	err = source.Download(ctx, s.Target, a, f)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}
