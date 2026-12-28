// Package wsb drives the Windows Sandbox CLI (wsb.exe) as the ordinary user
// through argument arrays. It generates and validates the
// sandbox configuration, parses wsb's --raw JSON strictly, and classifies
// failures without exposing subprocess output, configuration or guest command
// lines in errors.
package wsb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/command"
)

var (
	ErrUnavailable     = errors.New("wsb is not available")
	ErrSlotBusy        = errors.New("a Windows Sandbox is already running")
	ErrNotRunning      = errors.New("sandbox is not running")
	ErrMalformedOutput = errors.New("malformed wsb output")
	ErrIDMismatch      = errors.New("wsb started a sandbox with a different ID")
	ErrStillListed     = errors.New("sandbox is still listed after stop")
)

// ExitError is a wsb failure with an unrecognized exit code.
type ExitError struct {
	Op   string
	Code int
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("wsb %s failed (exit %#08x)", e.Op, hresult(e.Code))
}

// Go reports Windows exit codes as unsigned; PowerShell shows them signed.
// Comparing the low 32 bits accepts either.
func hresult(code int) int64 { return int64(code) & 0xFFFFFFFF }

const (
	coAppSingleUse     = 0x800401F6 // CO_E_APPSINGLEUSE: only one sandbox may exist
	errInvalidState    = 0x8007139F // ERROR_INVALID_STATE: no such running sandbox
	versionTimeout     = 10 * time.Second
	listTimeout        = 15 * time.Second
	startTimeout       = 3 * time.Minute
	stopTimeout        = time.Minute
	defaultStopConfirm = 15 * time.Second
	defaultStopPoll    = 500 * time.Millisecond
)

// Client runs Binary through Commands.
type Client struct {
	Binary   string
	Commands command.Runner

	stopConfirm, stopPoll time.Duration
}

// New resolves only Windows Sandbox's per-user app execution alias.
func New(commands command.Runner) (*Client, error) {
	binary, err := aliasPath()
	if err != nil || !filepath.IsAbs(binary) {
		return nil, ErrUnavailable
	}
	if elevated() {
		return nil, errors.New("run Windows Sandbox from a non-elevated Windows session")
	}
	return &Client{Binary: binary, Commands: commands}, nil
}

// Version is wsb's four-part package version.
type Version [4]int

func (v Version) String() string { return fmt.Sprintf("%d.%d.%d.%d", v[0], v[1], v[2], v[3]) }

func (c *Client) Version(ctx context.Context) (Version, error) {
	ctx, cancel := context.WithTimeout(ctx, versionTimeout)
	defer cancel()
	out, err := c.run(ctx, "version", "--version")
	if err != nil {
		return Version{}, err
	}
	parts := strings.Split(string(bytes.TrimSpace(out)), ".")
	var v Version
	if len(parts) != len(v) {
		return Version{}, malformed("version")
	}
	for i, part := range parts {
		n, err := strconv.ParseUint(part, 10, 16)
		if err != nil {
			return Version{}, malformed("version")
		}
		v[i] = int(n)
	}
	return v, nil
}

// Start creates the sandbox with exactly id. Only one sandbox can exist at a
// time; a second start fails with ErrSlotBusy even for the same id.
func (c *Client) Start(ctx context.Context, id string, config Config) error {
	id, err := normalizeID(id)
	if err != nil {
		return err
	}
	document, err := config.XML()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	out, err := c.run(ctx, "start", "start", "--raw", "--id", id, "--config", document)
	if err != nil {
		return err
	}
	var result struct {
		ID *string `json:"Id"`
	}
	if json.Unmarshal(out, &result) != nil || result.ID == nil {
		return malformed("start")
	}
	started, err := normalizeID(*result.ID)
	if err != nil {
		return malformed("start")
	}
	if started != id {
		return &MismatchError{Started: started}
	}
	return nil
}

// Connect creates the interactive desktop. Leave all streams on NUL because
// the desktop inherits them and outlives the CLI that launched it.
func (c *Client) Connect(ctx context.Context, id string) error {
	id, err := normalizeID(id)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.Binary, "connect", "--id", id, "--raw")
	hideWindow(cmd)
	if cmd.Run() != nil {
		return errors.New("wsb connect failed. Use an interactive Windows session")
	}
	return nil
}

// MismatchError reports a sandbox wsb started under another ID. It is running
// and holds the only slot, so the caller must record it before stopping it.
type MismatchError struct{ Started string }

func (e *MismatchError) Error() string { return "wsb start: " + ErrIDMismatch.Error() }
func (e *MismatchError) Unwrap() error { return ErrIDMismatch }

// List returns the lowercase IDs of existing sandboxes. wsb reports no state.
func (c *Client) List(ctx context.Context) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	out, err := c.run(ctx, "list", "list", "--raw")
	if err != nil {
		return nil, err
	}
	var result struct {
		WindowsSandboxEnvironments *[]*struct {
			ID *string `json:"Id"`
		}
	}
	if json.Unmarshal(out, &result) != nil || result.WindowsSandboxEnvironments == nil {
		return nil, malformed("list")
	}
	ids := make([]string, 0, len(*result.WindowsSandboxEnvironments))
	for _, sandbox := range *result.WindowsSandboxEnvironments {
		if sandbox == nil || sandbox.ID == nil {
			return nil, malformed("list")
		}
		id, err := normalizeID(*sandbox.ID)
		if err != nil {
			return nil, malformed("list")
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// Exec runs argv as SYSTEM in the sandbox and returns the guest exit code once
// it exits, as Windows' unsigned 32-bit value. The guest's output is not
// returned. Only ctx bounds it.
func (c *Client) Exec(ctx context.Context, id string, argv []string) (uint32, error) {
	id, err := normalizeID(id)
	if err != nil {
		return 0, err
	}
	line, err := CommandLine(argv)
	if err != nil {
		return 0, err
	}
	out, err := c.run(ctx, "exec", "exec", "--raw", "--id", id, "-r", "System", "-c", line)
	if err != nil {
		return 0, err
	}
	var result struct{ ExitCode *int64 }
	if json.Unmarshal(out, &result) != nil || result.ExitCode == nil || *result.ExitCode < -1<<31 || *result.ExitCode > 1<<32-1 {
		return 0, malformed("exec")
	}
	return uint32(hresult(int(*result.ExitCode))), nil // #nosec G115 -- masked to 32 bits.
}

// Stop stops the sandbox and confirms it is no longer listed. wsb stop exits
// 0 even for an unknown ID, so its success proves nothing.
func (c *Client) Stop(ctx context.Context, id string) error {
	id, err := normalizeID(id)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, stopTimeout)
	defer cancel()
	if _, err := c.run(ctx, "stop", "stop", "--id", id); err != nil {
		return err
	}
	confirm, poll := c.stopConfirm, c.stopPoll
	if confirm == 0 {
		confirm, poll = defaultStopConfirm, defaultStopPoll
	}
	deadline := time.Now().Add(confirm)
	for {
		ids, err := c.List(ctx)
		if err != nil {
			return err
		}
		if !slices.Contains(ids, id) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("wsb stop: %w", ErrStillListed)
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("wsb stop: %w", ctx.Err())
		case <-time.After(poll):
		}
	}
}

func (c *Client) run(ctx context.Context, op string, args ...string) ([]byte, error) {
	out, err := c.Commands.Output(ctx, c.Binary, args)
	if err == nil {
		return out, nil
	}
	var exit *command.ExitError
	if !errors.As(err, &exit) {
		return nil, fmt.Errorf("wsb %s: %w", op, err)
	}
	switch hresult(exit.Code) {
	case coAppSingleUse:
		return nil, fmt.Errorf("wsb %s: %w", op, ErrSlotBusy)
	case errInvalidState:
		return nil, fmt.Errorf("wsb %s: %w", op, ErrNotRunning)
	}
	return nil, &ExitError{Op: op, Code: exit.Code}
}

func malformed(op string) error { return fmt.Errorf("wsb %s: %w", op, ErrMalformedOutput) }

// normalizeID accepts only a bare GUID (8-4-4-4-12 hex) and lowercases it.
func normalizeID(id string) (string, error) {
	invalid := len(id) != 36
	for i := 0; i < len(id) && !invalid; i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			invalid = id[i] != '-'
		} else {
			invalid = !strings.ContainsRune("0123456789abcdefABCDEF", rune(id[i]))
		}
	}
	if invalid {
		return "", errors.New("sandbox ID is not a GUID")
	}
	return strings.ToLower(id), nil
}
