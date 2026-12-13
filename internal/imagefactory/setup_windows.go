//go:build windows

package imagefactory

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/guestagent"
)

const (
	guestStartBudget      = 90 * time.Second
	specializeBudget      = 120 * time.Second
	oobeBudget            = 180 * time.Second
	firstLogonBudget      = 120 * time.Second
	policyBudget          = 120 * time.Second
	settleBudget          = 150 * time.Second
	quiescenceBudget      = 420 * time.Second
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
	ToolResults     []toolOutcome    `json:"tool_results,omitempty"`
}

type toolRequest struct {
	Name      string `json:"name"`
	File      string `json:"file"`
	SHA256    string `json:"sha256"`
	INFSHA256 string `json:"inf_sha256,omitempty"`
	guestTool
}

type setupControlRequest struct {
	Action               string        `json:"action"`
	Name                 string        `json:"name"`
	User                 string        `json:"user"`
	AutologonSHA256      string        `json:"autologon_sha256"`
	Boot                 string        `json:"boot"`
	ElapsedMS            int64         `json:"elapsed_ms"`
	Defender             string        `json:"defender,omitempty"`
	OfflineTamperWritten bool          `json:"offline_tamper_written,omitempty"`
	Tool                 *toolRequest  `json:"tool,omitempty"`
	Tools                []toolRequest `json:"tools,omitempty"`
	ToolsDiskGUID        string        `json:"tools_disk_guid,omitempty"`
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
	return setupControlRequest{
		Action: action, Name: s.record.Name, User: s.config.GuestUser, AutologonSHA256: s.record.Manifest.AutologonSHA256,
		Boot: boot, ElapsedMS: elapsedMS, ToolsDiskGUID: s.record.ToolsDiskGUID,
	}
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
	if json.Unmarshal(b, &checkpoint) != nil || !checkpoint.valid(expected) {
		return checkpoint, errors.New("guest setup checkpoint invalid")
	}
	return checkpoint, nil
}

func (c setupCheckpoint) valid(phase string) bool {
	return c.Phase == phase && validSetupBoot(c.Boot) && validSetupBoot(c.SpecializeBoot) && c.Boot != c.SpecializeBoot && c.FailedStep == 0
}

func (c setupCheckpoint) sameBoot(prior setupCheckpoint) bool {
	return c.Boot == prior.Boot && c.SpecializeBoot == prior.SpecializeBoot && c.RebootFrom == prior.RebootFrom && c.Reboots == prior.Reboots
}

func (d *defenderObservation) uncovered() uint32 {
	missing := d.FixedVolumes
	for _, e := range d.Exclusions {
		if e.RootListed && e.CheckExit == 0 && e.Excluded {
			missing--
		}
	}
	return missing
}

func (q *quiescenceObservation) valid() bool {
	return q.RebootMask == 0 && q.PnPWait == 0 && q.DeviceProblems == 0 && q.RunOnce == 0 && q.NGenMask == 0 && q.NGenTimeoutMask == 0 &&
		q.CacheBytes > 0 && q.FirstMS > 0 && q.WarmMS > 0 && q.WarmMS <= 5000
}

func (o *policyObservation) wellFormed() bool {
	return o.Defender != nil && o.Defender.Requested != nil && o.Defender.Effective != nil &&
		o.Defender.FixedVolumes > 0 && o.Defender.FixedVolumes <= 64 && int(o.Defender.FixedVolumes) == len(o.Defender.Exclusions) &&
		o.Background != nil
}

func (o *policyObservation) verify(quiescence bool) error {
	if missing := o.Defender.uncovered(); missing != 0 {
		var each strings.Builder
		for _, e := range o.Defender.Exclusions {
			fmt.Fprintf(&each, " [listed=%t exit=%d excluded=%t]", e.RootListed, e.CheckExit, e.Excluded)
		}
		return fmt.Errorf("missing Defender root exclusion: fixed_volumes=%d uncovered=%d%s", o.Defender.FixedVolumes, missing, each.String())
	}
	if b := o.Background; !b.SearchStopped || !b.SearchDisabled || !b.HighPerformance || !b.UTC {
		return fmt.Errorf("required background controls failed: search_stopped=%t search_disabled=%t high_performance=%t utc=%t", b.SearchStopped, b.SearchDisabled, b.HighPerformance, b.UTC)
	}
	if quiescence {
		q := o.Quiet
		if q == nil {
			return errors.New("quiescence facts missing")
		}
		if !q.valid() {
			return fmt.Errorf("quiescence failed: reboot_mask=%d pnp_wait=%d device_problems=%d run_once=%d ngen_mask=%d ngen_timeout_mask=%d ngen_x86_drain_ms=%d ngen_x64_drain_ms=%d cache_bytes=%d powershell_first_ms=%d powershell_warm_ms=%d",
				q.RebootMask, q.PnPWait, q.DeviceProblems, q.RunOnce, q.NGenMask, q.NGenTimeoutMask, q.NGenX86DrainMS, q.NGenX64DrainMS, q.CacheBytes, q.FirstMS, q.WarmMS)
		}
	}
	return nil
}

func (s guestSetupSession) observePolicy(ctx context.Context, prior setupCheckpoint, phase, script string, budget time.Duration, target **policyObservation) (setupCheckpoint, error) {
	var next setupCheckpoint
	err := s.phase(ctx, phase, "started", budget, func(ctx context.Context) error {
		request := s.request(phase, prior.Boot, 0)
		request.Defender = s.config.Defender
		request.OfflineTamperWritten = s.record.Manifest.OfflineTamperWritten
		out, err := guestCommand(ctx, s.dial, script, request)
		var report struct {
			Checkpoint setupCheckpoint    `json:"checkpoint"`
			Facts      *policyObservation `json:"facts"`
		}
		if json.Unmarshal(out, &report) != nil || report.Facts == nil || !report.Facts.wellFormed() {
			if err != nil {
				return guestCommandError(script, out, err)
			}
			return errors.New("invalid guest policy facts")
		}
		*target = report.Facts
		isQuiescence := phase == "quiescence"
		if policy := s.record.Manifest.Policy; isQuiescence && policy != nil {
			before, after := policy.Defender.TamperProtected, report.Facts.Defender.TamperProtected
			if before != nil && after != nil {
				reenabled := !*before && *after
				s.record.Manifest.TamperReenabledAfterSettle = &reenabled
			}
		}
		if factErr := report.Facts.verify(isQuiescence); factErr != nil {
			return factErr
		}
		if err != nil {
			return guestCommandError(script, out, err)
		}
		cp := report.Checkpoint
		ms, found := cp.Steps[phase]
		if !cp.valid(phase) || !cp.sameBoot(prior) || !found || ms < 0 || ms > budget.Milliseconds() {
			return errors.New("policy phase checkpoint invalid")
		}
		next = cp
		return nil
	})
	return next, err
}

func (s guestSetupSession) installTools(ctx context.Context, policy setupCheckpoint, tools []tool, plan []toolRequest) (setupCheckpoint, error) {
	if !policy.valid("policy") || len(policy.ToolResults) != 0 {
		return setupCheckpoint{}, errors.New("tools require a clean policy checkpoint")
	}
	budget := 15 * time.Second
	for _, t := range tools {
		budget += time.Duration(t.InstallSeconds) * time.Second
	}
	var completed setupCheckpoint
	err := s.phase(ctx, "tools", "started", budget, func(ctx context.Context) error {
		started := time.Now()
		var results []toolOutcome
		for i, t := range tools {
			request := s.request("install-tool", policy.Boot, 0)
			request.Tool = &plan[i]
			installCtx, cancel := context.WithTimeout(ctx, time.Duration(t.InstallSeconds)*time.Second)
			next, err := s.checkpoint(installCtx, request, "policy")
			err = errors.Join(err, installCtx.Err())
			cancel()
			if err != nil {
				return fmt.Errorf("install %s: %w", t.Name, err)
			}
			if !next.sameBoot(policy) || len(next.ToolResults) != i+1 || !slices.Equal(results, next.ToolResults[:i]) {
				return errors.New("unexpected tool install checkpoint")
			}
			got := next.ToolResults[i]
			if got.Name != t.Name || !slices.Contains(t.ExitCodes, got.ExitCode) || got.RebootRequested != (got.ExitCode == 3010) {
				return errors.New("invalid tool install outcome")
			}
			results = next.ToolResults
			s.record.GuestSetupTools = results
		}
		request := s.request("tools", policy.Boot, time.Since(started).Milliseconds())
		request.Tools = plan
		next, err := s.checkpoint(ctx, request, "tools")
		if err != nil {
			return err
		}
		ms, found := next.Steps["tools"]
		if !next.sameBoot(policy) || !slices.Equal(results, next.ToolResults) || !found || ms < 0 || ms > budget.Milliseconds() {
			return errors.New("tools checkpoint invalid")
		}
		completed = next
		return nil
	})
	return completed, err
}

func guestToolsPlan(tools []tool) []toolRequest {
	var plan []toolRequest
	for _, t := range tools {
		request := toolRequest{Name: t.Name, File: t.File, SHA256: t.PayloadSHA256, guestTool: t.guestTool}
		if t.Kind == "vs-layout" {
			request.File = `VS\` + request.File
		}
		if t.Name == "git" {
			request.INFSHA256 = hashBytes([]byte(gitINF))
		}
		plan = append(plan, request)
	}
	return plan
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
	if !previous.valid("tools") {
		return setupCheckpoint{}, errors.New("settle reboot requires a tools checkpoint")
	}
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
	if after.Reboots != previous.Reboots+1 || after.RebootFrom != previous.Boot || after.Boot != boot || after.SpecializeBoot != previous.SpecializeBoot || !slices.Equal(previous.ToolResults, after.ToolResults) {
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
	policy, err := s.observePolicy(ctx, first, "policy", setupPolicyEntry, policyBudget, &s.record.Manifest.Policy)
	if err != nil {
		return err
	}
	tools := selectedTools(s.config.Tools)
	plan := guestToolsPlan(tools)
	installed, err := s.installTools(ctx, policy, tools, plan)
	if err != nil {
		return err
	}
	var settled setupCheckpoint
	if err := s.phase(ctx, "settle-reboot", "reboot-requested", settleBudget, func(ctx context.Context) error {
		var err error
		settled, err = s.settle(ctx, installed)
		return err
	}); err != nil {
		return err
	}
	if _, err := s.observePolicy(ctx, settled, "quiescence", setupQuiescenceEntry, quiescenceBudget, &s.record.Manifest.Quiescence); err != nil {
		return err
	}
	if err := s.phase(ctx, "validate", "started", validateBudget, func(ctx context.Context) error {
		started := time.Now()
		if err := validateGuest(ctx, s.config, s.record, s.dial); err != nil {
			return err
		}
		request := s.request("validated", settled.Boot, time.Since(started).Milliseconds())
		request.Tools = plan
		next, err := s.checkpoint(ctx, request, "validate")
		if err != nil {
			return err
		}
		if !next.sameBoot(settled) || !slices.Equal(settled.ToolResults, next.ToolResults) {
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
