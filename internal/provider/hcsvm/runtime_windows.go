//go:build windows

package hcsvm

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/GomerPiles/bivouac/internal/guestagent"

	"github.com/GomerPiles/bivouac/internal/vmhost"
	"golang.org/x/sys/windows/svc"
)

// Service controls only the optional VM host service, with rights granted by
// its installer. State preserves pending transitions; Start/Stop wait for SCM.
type Service interface {
	State(ctx context.Context) (installed bool, state svc.State, err error)
	Start(ctx context.Context) error
	Stop(ctx context.Context) error
}

// CheckVMHost checks a serving host without starting a service or a guest.
// Doctor and activation share this method. Serving distinguishes an unavailable
// host (retryable during startup) from an incompatible one (fail immediately).
func (o Options) CheckVMHost(ctx context.Context, host Host) (serving bool, err error) {
	info, err := hostInfo(ctx, host)
	if err != nil {
		return false, fmt.Errorf("VM host unavailable (install the service with bivouac vmhost install, or run bivouac vmhost run elevated): %w", err)
	}
	return true, CheckInfo(info, o.Image, o.CPU, o.MemoryMB)
}

func hostInfo(ctx context.Context, host Host) (vmhost.Info, error) {
	callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	return host.Info(callCtx)
}

// CheckInfo checks the image contract and host limits from one VM host snapshot.
func CheckInfo(info vmhost.Info, image string, cpu uint32, memoryMB uint64) error {
	if !slices.Contains(info.Images, image) {
		return fmt.Errorf("VM host has no image %q", image)
	}
	if info.ImageContracts[image] != guestagent.WindowsContract {
		return errors.New("HCS image requires the matching Windows guest agent contract; switch the bivouac binary, VM host service binary and image together")
	}
	if cpu > info.MaxCPU || memoryMB > info.MaxMemoryMB {
		return errors.New("guest size exceeds the VM host's limits")
	}
	return nil
}

func (p *Provider) Activate(ctx context.Context) error {
	if err := p.activate(ctx); err != nil {
		return err
	}
	p.mu.Lock()
	p.gpuEpoch++
	p.clearGPUFailure()
	p.mu.Unlock()
	return nil
}

func (p *Provider) activate(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	serving, lastInfoErr := p.opts.CheckVMHost(ctx, p.host)
	if serving {
		return lastInfoErr
	}
	if p.opts.Service == nil {
		return errors.New("VM host unavailable: install the service with bivouac vmhost install, or run bivouac vmhost run elevated")
	}
	for {
		installed, state, err := p.opts.Service.State(ctx)
		if err != nil {
			return fmt.Errorf("query VM host service: %w", err)
		}
		if !installed {
			return errors.New("VM host unavailable: install the service with bivouac vmhost install, or run bivouac vmhost run elevated")
		}
		switch state {
		case svc.Stopped:
			if err := p.opts.Service.Start(ctx); err != nil {
				return fmt.Errorf("start VM host service: %w", err)
			}
		case svc.StartPending, svc.StopPending:
			if err := waitRuntime(ctx); err != nil {
				return fmt.Errorf("wait for VM host readiness: %w", errors.Join(err, lastInfoErr))
			}
			continue
		case svc.Running:
		default:
			return errors.New("VM host service is not running or starting; check bivouac vmhost status")
		}
		break
	}
	// SCM reports Running before startup recovery (up to two minutes) and
	// pipe readiness. Wait for the actual API within the caller's bound.
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("wait for VM host readiness: %w", errors.Join(err, lastInfoErr))
		}
		// A serving but incompatible host must fail immediately, not retry.
		serving, err := p.opts.CheckVMHost(ctx, p.host)
		if serving {
			return err
		}
		if ctx.Err() != nil {
			return fmt.Errorf("wait for VM host readiness: %w", errors.Join(ctx.Err(), lastInfoErr, err))
		}
		lastInfoErr = err
		installed, state, err := p.opts.Service.State(ctx)
		if err != nil {
			return fmt.Errorf("query VM host service while waiting for readiness: %w", errors.Join(err, lastInfoErr))
		}
		if !installed || state == svc.Stopped {
			return fmt.Errorf("VM host service stopped while waiting for readiness: %w", lastInfoErr)
		}
		if err := waitRuntime(ctx); err != nil {
			return fmt.Errorf("wait for VM host readiness: %w", errors.Join(err, lastInfoErr))
		}
	}
}

func waitRuntime(ctx context.Context) error {
	timer := time.NewTimer(250 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (p *Provider) Deactivate(ctx context.Context) error {
	if p.opts.Service == nil {
		return nil
	}
	var lastCause error
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("VM host left running: %w", errors.Join(err, lastCause))
		}
		installed, state, err := p.opts.Service.State(ctx)
		if err != nil {
			return fmt.Errorf("VM host left running: query service: %w", errors.Join(err, lastCause))
		}
		if !installed || state == svc.Stopped {
			return nil
		}
		switch state {
		case svc.StartPending, svc.StopPending:
			lastCause = fmt.Errorf("VM host service transition pending (state %d)", state)
		case svc.Running:
			info, err := hostInfo(ctx, p.host)
			if err != nil {
				if ctx.Err() != nil {
					return fmt.Errorf("VM host left running: %w", errors.Join(ctx.Err(), lastCause, err))
				}
				lastCause = fmt.Errorf("cannot prove the VM host has no guests: %w", err)
				break
			}
			if info.Running != 0 {
				return fmt.Errorf("VM host left running: %d guest reservations remain across all callers", info.Running)
			}
			// The check/stop window is accepted: configured accounts are bivouac's
			// own and this daemon is exiting. Running includes failed-cleanup reservations.
			if err := p.opts.Service.Stop(ctx); err != nil {
				return fmt.Errorf("VM host left running: stop service: %w", err)
			}
			return nil
		default:
			return errors.New("VM host left running: service is paused or in an unsupported state")
		}
		if err := waitRuntime(ctx); err != nil {
			return fmt.Errorf("VM host left running: %w", errors.Join(err, lastCause))
		}
	}
}
