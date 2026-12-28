//go:build !windows

package control

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Lock is an exclusive kernel lock held until Release or process exit.
type Lock struct {
	f *os.File
}

func (f Files) commandLockPath() string { return filepath.Join(f.Dir, "command.lock") }
func (f Files) forceLockPath() string   { return filepath.Join(f.Dir, "force.lock") }

// Acquire takes the exclusive flock in the state directory, or fails with
// ErrAlreadyRunning. Only one daemon may manage the state and poll GitHub.
// The kernel releases the lock when the process exits, including a crash.
func (f Files) Acquire() (*Lock, error) {
	return acquireRetrying(func() (*Lock, error) { return f.tryAcquireFile(f.lockPath()) })
}

// AcquireLifecycle serializes CLI commands independently of daemon liveness.
func (f Files) AcquireLifecycle(ctx context.Context, force bool, waiting func()) (*Lock, error) {
	return f.waitLock(ctx, f.commandLockPath(), force, waiting)
}

// RequestForce signals a draining manager even while the CLI waits its turn.
func (f Files) RequestForce(ctx context.Context, waiting func()) (*Lock, error) {
	return f.waitLock(ctx, f.forceLockPath(), true, waiting)
}

// ForceRequested is transient. A crashed CLI cannot force a later shutdown.
func (f Files) ForceRequested() (bool, error) {
	return f.probeLockFile(f.forceLockPath())
}

func (f Files) waitLock(ctx context.Context, path string, force bool, waiting func()) (*Lock, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lock, err := f.tryAcquireFile(path)
		// A queued start must not overtake a request to cancel the old jobs.
		if err == nil && !force {
			pending, probeErr := f.ForceRequested()
			if probeErr != nil || pending {
				if err := errors.Join(probeErr, lock.Release()); err != nil {
					return nil, err
				}
				err = ErrAlreadyRunning
			}
		}
		if !errors.Is(err, ErrAlreadyRunning) {
			return lock, err
		}
		if waiting != nil {
			waiting()
			waiting = nil
		}
		select {
		case <-ctx.Done():
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func (f Files) tryAcquireFile(path string) (*Lock, error) {
	fh, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(fh.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = fh.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrAlreadyRunning
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return &Lock{f: fh}, nil
}

// Release drops the lock.
func (l *Lock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	return l.f.Close()
}

// probeLock reports whether another open file description holds the daemon
// lock exclusively. It takes a nonblocking shared flock and drops it at once;
// flock locks belong to the open file description, so a probe inside the
// daemon's own process neither succeeds nor releases the daemon's lock.
func (f Files) probeLock() (bool, error) {
	return f.probeLockFile(f.lockPath())
}

func (f Files) probeLockFile(path string) (bool, error) {
	fh, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = fh.Close() }()
	if err := syscall.Flock(int(fh.Fd()), syscall.LOCK_SH|syscall.LOCK_NB); err != nil {
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return true, nil
		}
		return false, err
	}
	return false, nil
}
