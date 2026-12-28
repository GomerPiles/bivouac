//go:build windows

package control

import (
	"context"
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

// Lock is an exclusive kernel lock.
type Lock struct {
	f      *os.File
	offset uint32
}

// Keep daemon liveness at byte zero for the portable launcher.
const (
	daemonByte = iota
	commandByte
	forceByte
)

// Acquire takes a nonblocking kernel byte-range lock. Windows releases it on
// process exit, including a crash before the PID file is written. The file
// remains in place: unlinking it would permit two different lock inodes.
func (f Files) Acquire() (*Lock, error) {
	return acquireRetrying(func() (*Lock, error) { return f.tryLock(daemonByte) })
}

// AcquireLifecycle serializes CLI commands independently of daemon liveness.
func (f Files) AcquireLifecycle(ctx context.Context, force bool, waiting func()) (*Lock, error) {
	return f.waitLock(ctx, commandByte, force, waiting)
}

// RequestForce signals a draining manager even while the CLI waits its turn.
func (f Files) RequestForce(ctx context.Context, waiting func()) (*Lock, error) {
	return f.waitLock(ctx, forceByte, true, waiting)
}

func (f Files) waitLock(ctx context.Context, offset uint32, force bool, waiting func()) (*Lock, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		lock, err := f.tryLock(offset)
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

// ForceRequested is transient. A crashed CLI cannot force a later shutdown.
func (f Files) ForceRequested() (bool, error) { return f.probeByte(forceByte) }

func (f Files) tryLock(offset uint32) (*Lock, error) {
	fh, err := os.OpenFile(f.lockPath(), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	err = windows.LockFileEx(windows.Handle(fh.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{Offset: offset})
	if err != nil {
		_ = fh.Close()
		if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
			return nil, ErrAlreadyRunning
		}
		return nil, err
	}
	return &Lock{f: fh, offset: offset}, nil
}

// Release drops the lock. It unlocks explicitly: Windows may release a
// closed handle's lock only after a delay.
func (l *Lock) Release() error {
	if l == nil || l.f == nil {
		return nil
	}
	err := windows.UnlockFileEx(windows.Handle(l.f.Fd()), 0, 1, 0, &windows.Overlapped{Offset: l.offset})
	return errors.Join(err, l.f.Close())
}

// probeLock reports whether another handle holds the daemon lock. It takes a
// nonblocking shared byte-range lock and unlocks it explicitly before closing:
// release on close may be delayed, which would make a starting daemon wait.
func (f Files) probeLock() (bool, error) { return f.probeByte(daemonByte) }

func (f Files) probeByte(offset uint32) (bool, error) {
	fh, err := os.OpenFile(f.lockPath(), os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = fh.Close() }()
	handle := windows.Handle(fh.Fd())
	err = windows.LockFileEx(handle, windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &windows.Overlapped{Offset: offset})
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return false, windows.UnlockFileEx(handle, 0, 1, 0, &windows.Overlapped{Offset: offset})
}
