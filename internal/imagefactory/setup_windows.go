//go:build windows

package imagefactory

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/guestagent"
)

const (
	guestStartBudget      = 90 * time.Second
	specializeBudget      = 120 * time.Second
	oobeBudget            = 180 * time.Second
	firstLogonBudget      = 120 * time.Second
	settleBudget          = 150 * time.Second
	validateBudget        = 300 * time.Second
	sanitizeBudget        = 90 * time.Second
	shutdownRequestBudget = 15 * time.Second
	shutdownExitBudget    = 45 * time.Second
	shutdownAbsentBudget  = 30 * time.Second
	shutdownBudget        = shutdownRequestBudget + shutdownExitBudget + shutdownAbsentBudget
	maxSettleReboots      = 1
)

type setupTransition struct {
	Phase      string    `json:"phase"`
	State      string    `json:"state"`
	ObservedAt time.Time `json:"observed_at"`
	ElapsedMS  int64     `json:"elapsed_ms"`
}

type setupCheckpoint struct {
	Phase           string           `json:"phase"`
	Boot            string           `json:"boot"`
	SpecializeBoot  string           `json:"specialize_boot"`
	RebootFrom      string           `json:"reboot_from"`
	Reboots         uint32           `json:"reboots"`
	FailedStep      uint32           `json:"failed_step"`
	ServicingBefore *uint32          `json:"servicing_before,omitempty"`
	ServicingAfter  *uint32          `json:"servicing_after,omitempty"`
	Steps           map[string]int64 `json:"steps"`
}

type setupControlRequest struct {
	Action          string `json:"action"`
	Name            string `json:"name"`
	User            string `json:"user"`
	AutologonSHA256 string `json:"autologon_sha256"`
	Boot            string `json:"boot"`
	ElapsedMS       int64  `json:"elapsed_ms"`
}

type guestSetupSession struct {
	record    *record
	config    Config
	dial      guestagent.Dialer
	save      func() error
	bootStart time.Time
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

func (s guestSetupSession) phase(ctx context.Context, name, startState string, budget time.Duration, run func(context.Context) error) error {
	if err := s.transition(name, startState, 0); err != nil {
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

func (s guestSetupSession) request(action, boot string, elapsedMS int64) setupControlRequest {
	return setupControlRequest{action, s.record.Name, s.config.GuestUser, s.record.Manifest.AutologonSHA256, boot, elapsedMS}
}

func validSetupBoot(boot string) bool {
	if len(boot) != 32 {
		return false
	}
	_, err := hex.DecodeString(boot)
	return err == nil && boot == strings.ToLower(boot)
}

func (s guestSetupSession) checkpoint(ctx context.Context, request setupControlRequest, expected string) (setupCheckpoint, error) {
	var checkpoint setupCheckpoint
	b, err := guestRun(ctx, s.dial, setupEntry, request)
	if err != nil {
		return checkpoint, err
	}
	if json.Unmarshal(b, &checkpoint) != nil || checkpoint.Phase != expected || !validSetupBoot(checkpoint.Boot) || !validSetupBoot(checkpoint.SpecializeBoot) || checkpoint.Boot == checkpoint.SpecializeBoot || checkpoint.FailedStep != 0 {
		return checkpoint, errors.New("guest setup checkpoint invalid")
	}
	return checkpoint, nil
}

func (s guestSetupSession) firstLogon(ctx context.Context) (setupCheckpoint, error) {
	// Before the interactive agent is available the guest can only report
	// through its disk. Use the host boot-to-agent interval less the two
	// same-boot script durations as the OOBE bound. This includes startup,
	// scheduling and connection overhead before the agent is reachable.
	early, cancel := context.WithDeadline(ctx, s.bootStart.Add(specializeBudget+oobeBudget+firstLogonBudget))
	defer cancel()
	if err := waitAgent(early, s.dial); err != nil {
		return setupCheckpoint{}, err
	}
	bootToAgent := time.Since(s.bootStart).Milliseconds()
	checkpoint, err := s.checkpoint(early, s.request("firstlogon", "", 0), "firstlogon")
	if err != nil {
		return checkpoint, err
	}
	if checkpoint.Reboots != 0 || checkpoint.RebootFrom != "" || len(checkpoint.Steps) != 2 {
		return checkpoint, errors.New("unexpected FirstLogon checkpoint")
	}
	specializeMS, specializeOK := checkpoint.Steps["specialize"]
	firstLogonMS, firstLogonOK := checkpoint.Steps["firstlogon"]
	if !specializeOK || !firstLogonOK {
		return checkpoint, errors.New("missing same-boot setup durations")
	}
	specializeElapsed := min(max(0, specializeMS), specializeBudget.Milliseconds())
	firstLogonElapsed := min(max(0, firstLogonMS), firstLogonBudget.Milliseconds())
	oobeMS := max(0, bootToAgent-specializeElapsed-firstLogonElapsed)
	for _, phase := range []struct {
		name   string
		budget time.Duration
		ms     int64
	}{{"specialize", specializeBudget, specializeMS}, {"oobe", oobeBudget, oobeMS}, {"firstlogon", firstLogonBudget, firstLogonMS}} {
		ms := phase.ms
		if ms < 0 || ms > phase.budget.Milliseconds() {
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
	if err := guestReboot(ctx, s.dial, s.request("reboot", previous.Boot, 0)); err != nil {
		return setupCheckpoint{}, err
	}
	if err := s.transition("settle-reboot", "reboot-acknowledged", 0); err != nil {
		return setupCheckpoint{}, err
	}
	boot, err := s.waitForNewBoot(ctx, previous.Boot)
	if err != nil {
		return setupCheckpoint{}, err
	}
	if boot == previous.SpecializeBoot {
		return setupCheckpoint{}, errors.New("settle reboot returned the specialize boot")
	}
	// The boot probe already proved agent readiness. A failed or ambiguous
	// checkpoint update is fatal, even if the guest reports another reset.
	after, err := s.checkpoint(ctx, s.request("settled", boot, 0), "settle-reboot")
	if err != nil {
		return after, err
	}
	if after.Reboots > maxSettleReboots {
		return after, errors.New("planned guest reboot bound exceeded")
	}
	if after.Reboots != previous.Reboots+1 || after.RebootFrom != previous.Boot || after.Boot != boot || after.SpecializeBoot != previous.SpecializeBoot {
		return after, errors.New("settle reboot did not prove a new boot")
	}
	if after.ServicingBefore == nil || *after.ServicingBefore > 3 || after.ServicingAfter == nil || *after.ServicingAfter > 3 {
		return after, errors.New("settle reboot facts invalid")
	}
	s.record.ServicingBefore, s.record.ServicingAfter = after.ServicingBefore, after.ServicingAfter
	if *after.ServicingAfter != 0 {
		return after, fmt.Errorf("servicing reboot still pending: mask=%d", *after.ServicingAfter)
	}
	return after, nil
}

func (s guestSetupSession) waitForNewBoot(ctx context.Context, previous string) (string, error) {
	request := s.request("boot", "", 0)
	for ctx.Err() == nil {
		attempt, cancel := context.WithTimeout(ctx, guestProbeTimeout)
		out, err := guestCommand(attempt, s.dial, setupEntry, request)
		cancel()
		if ctx.Err() != nil {
			break
		}
		boot := string(out)
		switch {
		case err == nil:
			if validSetupBoot(boot) && boot != previous {
				return boot, nil
			}
		case transientGuestProbe(err):
			// The old agent or its PowerShell child may stop during shutdown.
		default:
			var status *guestagent.ExitError
			// Step 11 rejects the guest identity. Other process failures
			// are retryable here, including registry access during shutdown.
			if !errors.As(err, &status) || status.Code == 11 {
				return "", guestCommandError(setupEntry, out, err)
			}
		}
		select {
		case <-ctx.Done():
		case <-time.After(guestProbePause):
		}
	}
	return "", fmt.Errorf("wait for new setup boot: %w", ctx.Err())
}

func (s guestSetupSession) prepare(ctx context.Context) error {
	first, err := s.firstLogon(ctx)
	if err != nil {
		return err
	}
	// Policy and tools run after FirstLogon and before requesting the reset.
	var settled setupCheckpoint
	if err := s.phase(ctx, "settle-reboot", "reboot-requested", settleBudget, func(ctx context.Context) error {
		var err error
		settled, err = s.settle(ctx, first)
		return err
	}); err != nil {
		return err
	}
	// Quiescence runs on the proven new boot, before validating the desktop.
	if err := s.phase(ctx, "validate", "started", validateBudget, func(ctx context.Context) error {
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
	return s.phase(ctx, "sanitize", "started", sanitizeBudget, func(ctx context.Context) error {
		if err := sanitizeGuest(ctx, s.config, s.record, s.dial, settled.Boot); err != nil {
			return err
		}
		s.record.SetupBoot = settled.Boot
		return nil
	})
}

func (s guestSetupSession) shutdown(ctx context.Context, waitExit, waitAbsent func(context.Context) error) error {
	return s.phase(ctx, "shutdown", "started", shutdownBudget, func(ctx context.Context) error {
		request, cancelRequest := context.WithTimeout(ctx, shutdownRequestBudget)
		out, err := guestRun(request, s.dial, setupEntry, s.request("shutdown", s.record.SetupBoot, 0))
		err = errors.Join(err, request.Err())
		cancelRequest()
		if err != nil {
			return err
		}
		if string(out) != "shutdown-scheduled" {
			return errors.New("guest shutdown acknowledgement invalid")
		}
		exit, cancelExit := context.WithTimeout(ctx, shutdownExitBudget)
		err = errors.Join(waitExit(exit), exit.Err())
		cancelExit()
		if err != nil {
			return fmt.Errorf("wait for graceful exit: %w", err)
		}
		absence, cancelAbsent := context.WithTimeout(ctx, shutdownAbsentBudget)
		defer cancelAbsent()
		if err := errors.Join(waitAbsent(absence), absence.Err()); err != nil {
			return fmt.Errorf("wait for system absence: %w", err)
		}
		return nil
	})
}
