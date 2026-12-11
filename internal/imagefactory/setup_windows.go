//go:build windows

package imagefactory

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/GomerPiles/bivouac/internal/guestagent"
)

const (
	specializeBudget = 120 * time.Second
	oobeBudget       = 180 * time.Second
	firstLogonBudget = 120 * time.Second
	settleBudget     = 150 * time.Second
	validateBudget   = 300 * time.Second
	sanitizeBudget   = 90 * time.Second
	shutdownBudget   = 45 * time.Second
	maxSettleReboots = 1
)

type previousSetupBoot struct{}

func (*previousSetupBoot) Error() string { return "settle reboot still on previous boot" }

type setupTransition struct {
	Phase      string    `json:"phase"`
	State      string    `json:"state"`
	ObservedAt time.Time `json:"observed_at"`
	ElapsedMS  int64     `json:"elapsed_ms"`
}

type setupCheckpoint struct {
	Phase           string           `json:"phase"`
	Boot            int64            `json:"boot"`
	SpecializeBoot  int64            `json:"specialize_boot"`
	RebootFrom      int64            `json:"reboot_from"`
	Reboots         uint32           `json:"reboots"`
	FailedStep      uint32           `json:"failed_step"`
	ServicingBefore *uint32          `json:"servicing_before"`
	ServicingAfter  *uint32          `json:"servicing_after"`
	Steps           map[string]int64 `json:"steps"`
}

type setupControlRequest struct {
	Action          string `json:"action"`
	Name            string `json:"name"`
	User            string `json:"user"`
	AutologonSHA256 string `json:"autologon_sha256"`
	Boot            int64  `json:"boot"`
	ElapsedMS       int64  `json:"elapsed_ms"`
}

type guestSetupSession struct {
	record *record
	config Config
	dial   guestagent.Dialer
	save   func() error
}

func (s guestSetupSession) transition(phase, state string, elapsedMS int64) error {
	s.record.Phase = phase
	s.record.SetupTransitions = append(s.record.SetupTransitions, setupTransition{phase, state, time.Now().UTC(), elapsedMS})
	if state == "complete" {
		if s.record.Manifest.PhaseMS == nil {
			s.record.Manifest.PhaseMS = make(map[string]int64)
		}
		s.record.Manifest.PhaseMS[phase] = elapsedMS
	}
	return s.save()
}

func (s guestSetupSession) phase(ctx context.Context, name string, budget time.Duration, run func(context.Context) error) error {
	if err := s.transition(name, "started", 0); err != nil {
		return err
	}
	started := time.Now()
	phaseCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	err := run(phaseCtx)
	if phaseCtx.Err() != nil {
		err = errors.Join(err, phaseCtx.Err())
	}
	state := "complete"
	if err != nil {
		state = "failed"
		err = fmt.Errorf("guest %s: %w", name, err)
	}
	return errors.Join(err, s.transition(name, state, time.Since(started).Milliseconds()))
}

func (s guestSetupSession) request(action string, boot, elapsedMS int64) setupControlRequest {
	return setupControlRequest{action, s.record.Name, s.config.GuestUser, s.record.Manifest.AutologonSHA256, boot, elapsedMS}
}

func (s guestSetupSession) checkpoint(ctx context.Context, request setupControlRequest, expected string) (setupCheckpoint, error) {
	var checkpoint setupCheckpoint
	b, err := guestRun(ctx, s.dial, setupEntry, request)
	if err != nil {
		return checkpoint, err
	}
	if json.Unmarshal(b, &checkpoint) != nil || checkpoint.Phase != expected || checkpoint.Boot <= 0 || checkpoint.SpecializeBoot <= 0 || checkpoint.Boot == checkpoint.SpecializeBoot || checkpoint.FailedStep != 0 {
		return checkpoint, errors.New("guest setup checkpoint invalid")
	}
	return checkpoint, nil
}

func (s guestSetupSession) firstLogon(ctx context.Context) (setupCheckpoint, error) {
	// Before the interactive agent is available the guest can only report
	// through its disk. Bound the whole wait, then enforce each guest deadline
	// against the durable durations on the first connection.
	early, cancel := context.WithTimeout(ctx, specializeBudget+oobeBudget+firstLogonBudget)
	defer cancel()
	if err := waitAgent(early, s.dial, false); err != nil {
		return setupCheckpoint{}, err
	}
	checkpoint, err := s.checkpoint(early, s.request("firstlogon", 0, 0), "firstlogon")
	if err != nil {
		return checkpoint, err
	}
	if checkpoint.Reboots != 0 || checkpoint.RebootFrom != 0 || len(checkpoint.Steps) != 3 {
		return checkpoint, errors.New("unexpected FirstLogon checkpoint")
	}
	for _, phase := range []struct {
		name   string
		budget time.Duration
	}{{"specialize", specializeBudget}, {"oobe", oobeBudget}, {"firstlogon", firstLogonBudget}} {
		ms, ok := checkpoint.Steps[phase.name]
		if !ok || ms < 0 || ms > phase.budget.Milliseconds() {
			err := fmt.Errorf("guest %s duration outside deadline: elapsed_ms=%d", phase.name, ms)
			return checkpoint, errors.Join(err, s.transition(phase.name, "failed", ms))
		}
		if err := s.transition(phase.name, "complete", ms); err != nil {
			return checkpoint, err
		}
	}
	return checkpoint, nil
}

func (s guestSetupSession) settle(ctx context.Context, previous setupCheckpoint) (setupCheckpoint, error) {
	if previous.Reboots >= maxSettleReboots {
		return setupCheckpoint{}, errors.New("planned guest reboot bound exceeded")
	}
	if err := s.transition("settle-reboot", "reboot-requested", 0); err != nil {
		return setupCheckpoint{}, err
	}
	if err := guestReboot(ctx, s.dial, s.request("reboot", previous.Boot, 0)); err != nil {
		return setupCheckpoint{}, err
	}
	if err := s.transition("settle-reboot", "agent-disconnected", 0); err != nil {
		return setupCheckpoint{}, err
	}
	var after setupCheckpoint
	for {
		if err := waitAgent(ctx, s.dial, true); err != nil {
			return after, err
		}
		var err error
		after, err = s.checkpoint(ctx, s.request("settled", previous.Boot, 0), "settle-reboot")
		var oldBoot *previousSetupBoot
		if !errors.As(err, &oldBoot) {
			if err != nil {
				return after, err
			}
			break
		}
		// This refusal occurs before any mutation. A dropped connection
		// or an ambiguous command outcome is never retried here.
		select {
		case <-ctx.Done():
			return after, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	if after.Reboots > maxSettleReboots {
		return after, errors.New("planned guest reboot bound exceeded")
	}
	if after.Reboots != previous.Reboots+1 || after.RebootFrom != previous.Boot || after.Boot == previous.Boot || after.SpecializeBoot != previous.SpecializeBoot {
		return after, errors.New("settle reboot did not prove a new boot")
	}
	ms, ok := after.Steps["settle-reboot"]
	if !ok || ms < 0 || ms > settleBudget.Milliseconds() || after.ServicingBefore == nil || *after.ServicingBefore > 3 || after.ServicingAfter == nil || *after.ServicingAfter > 3 {
		return after, errors.New("settle reboot facts invalid")
	}
	s.record.ServicingBefore, s.record.ServicingAfter = after.ServicingBefore, after.ServicingAfter
	if *after.ServicingAfter != 0 {
		return after, fmt.Errorf("servicing reboot still pending: mask=%d", *after.ServicingAfter)
	}
	return after, nil
}

func (s guestSetupSession) prepare(ctx context.Context) error {
	first, err := s.firstLogon(ctx)
	if err != nil {
		return err
	}
	// Policy and tools run after FirstLogon and before requesting the reset.
	var settled setupCheckpoint
	if err := s.phase(ctx, "settle-reboot", settleBudget, func(ctx context.Context) error {
		var err error
		settled, err = s.settle(ctx, first)
		return err
	}); err != nil {
		return err
	}
	// Quiescence runs on the proven new boot, before validating the desktop.
	if err := s.phase(ctx, "validate", validateBudget, func(ctx context.Context) error {
		started := time.Now()
		if err := validateGuest(ctx, s.config, s.record, s.dial); err != nil {
			return err
		}
		next, err := s.checkpoint(ctx, s.request("validated", settled.Boot, time.Since(started).Milliseconds()), "validate")
		if err != nil {
			return err
		}
		if next.Boot != settled.Boot || next.Reboots != settled.Reboots {
			return errors.New("guest boot changed during validation")
		}
		return nil
	}); err != nil {
		return err
	}
	return s.phase(ctx, "sanitize", sanitizeBudget, func(ctx context.Context) error {
		if err := sanitizeGuest(ctx, s.config, s.record, s.dial, settled.Boot); err != nil {
			return err
		}
		s.record.SetupBoot = settled.Boot
		return nil
	})
}

func (s guestSetupSession) shutdown(ctx context.Context, wait func(context.Context) error) error {
	return s.phase(ctx, "shutdown", shutdownBudget, func(ctx context.Context) error {
		out, err := guestRun(ctx, s.dial, setupEntry, s.request("shutdown", s.record.SetupBoot, 0))
		if err != nil {
			return err
		}
		if string(out) != "shutdown-scheduled" {
			return errors.New("guest shutdown acknowledgement invalid")
		}
		return wait(ctx)
	})
}
