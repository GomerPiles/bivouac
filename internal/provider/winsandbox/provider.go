// Package winsandbox runs disposable Windows guests in Windows Sandbox
// through the unelevated wsb CLI. wsb keeps no metadata, so ownership is a
// per-instance record holding the sandbox GUID, written before wsb starts it.
package winsandbox

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/runner"
	"github.com/GomerPiles/bivouac/internal/winrunner"
	"github.com/GomerPiles/bivouac/internal/wsb"
)

// Client is the part of *wsb.Client the provider uses.
type Client interface {
	Version(ctx context.Context) (wsb.Version, error)
	Start(ctx context.Context, id string, config wsb.Config) error
	List(ctx context.Context) ([]string, error)
	Connect(ctx context.Context, id string) error
	Exec(ctx context.Context, id string, argv []string) (uint32, error)
	Stop(ctx context.Context, id string) error
}

// Options configure a provider. Resolve is retried until it succeeds, so the
// provider can be built before Windows Sandbox is available.
type Options struct {
	Name         string
	ControllerID string
	// Dir holds the ownership records.
	Dir           string
	MemoryMB      int
	Window        string
	GPU           bool
	Trusted       bool
	Executable    string
	RunnerArchive string
	RunnerSHA256  string
	Limits        Limits
	Resolve       func() (Client, error)
	ReadPool      func() (Pool, error)
}

// Provider manages at most one sandbox: wsb runs one per host.
type Provider struct {
	opts    Options
	poll    time.Duration
	offline bool
	boot    string

	startMu sync.Mutex // Serialize dispatch and teardown of its durable record.
	mu      sync.Mutex
	client  Client
}

var (
	_ provider.Provider  = (*Provider)(nil)
	_ provider.Activator = (*Provider)(nil)
	_ provider.Admitter  = (*Provider)(nil)
)

const readyProbeTimeout = 30 * time.Second

func New(opts Options) (*Provider, error) {
	if !opts.Trusted || !filepath.IsAbs(opts.Executable) || !filepath.IsAbs(opts.RunnerArchive) || len(opts.RunnerSHA256) != 64 {
		return nil, errors.New("sandbox requires trusted jobs and a pinned Windows runner")
	}
	if opts.Name == "" || opts.ControllerID == "" || !filepath.IsAbs(opts.Dir) || opts.Resolve == nil || opts.ReadPool == nil {
		return nil, errors.New("invalid winsandbox provider dependencies")
	}
	if opts.MemoryMB < 2048 || opts.MemoryMB > 64<<10 {
		return nil, errors.New("winsandbox memory must be 2..64 GB")
	}
	if l := opts.Limits; l.WarnPercent < 1 || l.LimitPercent > 90 || l.WarnPercent >= l.LimitPercent {
		return nil, errors.New("invalid kernel pool thresholds")
	}
	if err := makeRecordDir(opts.Dir); err != nil {
		return nil, err
	}
	return &Provider{opts: opts, poll: time.Second, boot: bootID()}, nil
}

func (p *Provider) Name() string { return p.opts.Name }

func (p *Provider) Capabilities() provider.Capabilities {
	gpu := provider.GPUNone
	if p.opts.GPU {
		gpu = provider.GPUParavirtualized
	}
	return provider.Capabilities{GPU: gpu, DesktopSession: true, DisplayTransport: "rdp", HostLimit: 1}
}

func (p *Provider) wsb() (Client, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.client == nil {
		client, err := p.opts.Resolve()
		if err != nil {
			return nil, err
		}
		p.client = client
	}
	return p.client, nil
}

// Activate checks that wsb resolves and answers. There is no runtime to start.
func (p *Provider) Activate(ctx context.Context) error {
	if err := p.prunePending(); err != nil {
		return err
	}
	if err := CheckArchive(p.opts.RunnerArchive, p.opts.RunnerSHA256); err != nil {
		return err
	}
	client, err := p.wsb()
	if err != nil {
		return err
	}
	_, err = client.Version(ctx)
	return err
}

func (p *Provider) Deactivate(context.Context) error { return nil }

// Admission measures the host kernel pool on every call.
func (p *Provider) Admission() provider.Admission {
	pool, err := p.opts.ReadPool()
	if err != nil {
		return provider.Admission{Blocked: true, Reason: "kernel pool unavailable: " + err.Error()}
	}
	return p.opts.Limits.Admit(pool)
}

// Create records a fresh sandbox GUID. It does not call wsb.
func (p *Provider) Create(_ context.Context, spec provider.Spec) error {
	if spec.Meta.ControllerID != p.opts.ControllerID || !p.managed(spec.Name) || spec.Name != p.prefix()+spec.Meta.InstanceID {
		return provider.ErrNotOwned
	}
	if spec.Baseline != "" || spec.CPU != 0 || (spec.MemoryMB != 0 && spec.MemoryMB != p.opts.MemoryMB) {
		return errors.New("winsandbox spec disagrees with provider settings")
	}
	id, err := newGUID()
	if err != nil {
		return err
	}
	return p.create(record{Name: spec.Name, SandboxID: id, Meta: spec.Meta})
}

func (p *Provider) Start(ctx context.Context, name string, launchLog io.Writer) error {
	p.startMu.Lock()
	defer p.startMu.Unlock()
	rec, err := p.owned(name)
	if err != nil {
		return err
	}
	if rec.StartPending || rec.Staged {
		return errors.New("sandbox start already attempted")
	}
	if a := p.Admission(); a.Blocked {
		return errors.New("admission blocked: " + a.Reason)
	}
	client, err := p.wsb()
	if err != nil {
		return err
	}
	ids, err := client.List(ctx)
	if err != nil {
		return err
	}
	if len(ids) > 0 {
		return fmt.Errorf("winsandbox start: %w", wsb.ErrSlotBusy)
	}
	dir := p.input(name)
	archive, err := winrunner.SelectArchive(ctx, p.opts.RunnerArchive, p.opts.RunnerSHA256)
	if err != nil {
		return err
	}
	if err = stage(dir, p.opts.Executable, archive); err != nil {
		return err
	}
	rec.Staged = true
	rec.StartPending = true
	rec.BootID = p.boot
	if err = p.save(rec); err != nil {
		return errors.Join(err, unstage(dir))
	}
	config := wsb.Config{Networking: wsb.Enable, VGpu: wsb.Disable, MemoryMB: p.opts.MemoryMB,
		MappedFolders: []wsb.MappedFolder{{HostFolder: dir, SandboxFolder: inputDir, ReadOnly: true}}}
	if p.offline {
		config.Networking = wsb.Disable
	}
	if p.opts.GPU {
		config.VGpu = wsb.Enable
	}
	err = client.Start(ctx, rec.SandboxID, config)
	rec.StartPending = false
	if mismatch := (*wsb.MismatchError)(nil); errors.As(err, &mismatch) {
		// The started sandbox holds the slot: record it so teardown stops it.
		rec.SandboxID = mismatch.Started
		return errors.Join(err, p.save(rec))
	}
	if errors.Is(err, wsb.ErrSlotBusy) {
		return errors.Join(err, p.save(rec))
	}
	if err != nil {
		return err
	}
	if err = p.save(rec); err != nil {
		return err
	}
	_, err = fmt.Fprintf(launchLog, "Windows Sandbox %s started\n", rec.SandboxID)
	return err
}

// Finish the desktop and listener checks before requesting a registration.
func (p *Provider) WaitReady(ctx context.Context, name string) error {
	if err := p.waitSystem(ctx, name); err != nil {
		return err
	}
	c, id, err := p.session(ctx, name)
	if err != nil {
		return err
	}
	finishWindow := wsb.WatchWindow(ctx, id, p.opts.Window)
	defer finishWindow()
	if err := c.Connect(ctx, id); err != nil {
		return err
	}
	code, err := c.Exec(ctx, id, bootstrapCommand())
	if err != nil {
		return fmt.Errorf("sandbox bootstrap: %w", err)
	}
	if code != 0 {
		if code == invalidRunnerCode {
			return runner.Invalid(errors.New("sandbox rejected the runner archive"))
		}
		return bootstrapFailure(code)
	}
	return p.waitGuest(ctx, c, id, readyCode)
}

type bootstrapFailure uint32

func (code bootstrapFailure) Error() string {
	steps := [...]string{"mapped executable", "SYSTEM identity", "runner provisioning", "task registration", "task verification", "task start", "interactive runner check"}
	if code >= 10 && code < 10+bootstrapFailure(len(steps)) {
		return "Sandbox bootstrap failed at " + steps[code-10]
	}
	return "Sandbox bootstrap failed"
}

func (p *Provider) waitSystem(ctx context.Context, name string) error {
	rec, err := p.owned(name)
	if err != nil {
		return err
	}
	client, err := p.wsb()
	if err != nil {
		return err
	}
	var last error
	for {
		running, err := listed(ctx, client, rec.SandboxID)
		if err == nil && !running {
			return errors.New("sandbox is no longer listed")
		}
		if err == nil {
			probeCtx, cancel := context.WithTimeout(ctx, readyProbeTimeout)
			var code uint32
			code, err = client.Exec(probeCtx, rec.SandboxID, []string{`C:\Windows\System32\cmd.exe`, "/c", "exit", "0"})
			cancel()
			if err == nil && code == 0 {
				return nil
			}
			if err == nil {
				err = fmt.Errorf("readiness probe exited %d", code)
			}
		}
		last = err
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w (last probe: %w)", ctx.Err(), last)
		case <-time.After(p.poll):
		}
	}
}

// Guest output is never mapped back to the host.
func (p *Provider) CollectDiagnostics(_ context.Context, name, _ string) error {
	_, err := p.owned(name)
	return err
}

func (p *Provider) Status(ctx context.Context, name string) (provider.Status, error) {
	rec, err := p.load(name)
	if errors.Is(err, provider.ErrNotFound) {
		return provider.Status{}, nil
	}
	if err != nil {
		return provider.Status{}, err
	}
	client, err := p.wsb()
	if err != nil {
		return provider.Status{}, err
	}
	running, err := listed(ctx, client, rec.SandboxID)
	running = running && !rec.previousBoot(p.boot)
	if err != nil || !rec.visible(running) {
		return provider.Status{}, err
	}
	return provider.Status{Exists: true, Running: running, Owned: rec.Meta.ControllerID == p.opts.ControllerID, Meta: rec.Meta}, nil
}

// Stop has no graceful phase: wsb stop ends the sandbox.
func (p *Provider) Stop(ctx context.Context, name string, _ time.Duration) error {
	p.startMu.Lock()
	defer p.startMu.Unlock()
	rec, err := p.owned(name)
	if err != nil {
		return err
	}
	return p.stopListed(ctx, &rec)
}

func (p *Provider) Delete(ctx context.Context, name string) error {
	p.startMu.Lock()
	defer p.startMu.Unlock()
	rec, err := p.owned(name)
	if err != nil {
		return err
	}
	if err := p.stopListed(ctx, &rec); err != nil {
		return err
	}
	if rec.Staged {
		if err := unstage(p.input(name)); err != nil {
			return err
		}
	}
	if rec.StartPending {
		rec.Staged = false
		return p.save(rec)
	}
	return p.remove(name)
}

// stopListed stops only the recorded GUID, and only while it is listed.
func (p *Provider) stopListed(ctx context.Context, rec *record) error {
	if rec.previousBoot(p.boot) {
		rec.StartPending = false
		return nil
	}
	client, err := p.wsb()
	if err != nil {
		return err
	}
	running, err := listed(ctx, client, rec.SandboxID)
	if err != nil || !running {
		return err
	}
	if rec.StartPending {
		// Record that this start took effect before Stop can remove its evidence.
		rec.StartPending = false
		if err := p.save(*rec); err != nil {
			return err
		}
	}
	finishWindow := wsb.WatchWindow(ctx, rec.SandboxID, p.opts.Window)
	defer finishWindow()
	return client.Stop(ctx, rec.SandboxID)
}

// List reports active records and every unrecorded sandbox, which holds the
// host's only slot and is never touched.
func (p *Provider) List(ctx context.Context) ([]provider.Owned, []provider.Foreign, error) {
	recs, err := p.records()
	if err != nil {
		return nil, nil, err
	}
	client, err := p.wsb()
	if err != nil {
		return nil, nil, err
	}
	ids, err := client.List(ctx)
	if err != nil {
		return nil, nil, err
	}
	var owned []provider.Owned
	var foreign []provider.Foreign
	for _, rec := range recs {
		running := !rec.previousBoot(p.boot) && slices.Contains(ids, rec.SandboxID)
		if !rec.visible(running) {
			continue
		}
		if running {
			ids = slices.DeleteFunc(ids, func(id string) bool { return id == rec.SandboxID })
		}
		if rec.Meta.ControllerID == p.opts.ControllerID {
			owned = append(owned, provider.Owned{Name: rec.Name, Running: running, Meta: rec.Meta})
		} else {
			foreign = append(foreign, provider.Foreign{Name: rec.Name, Running: running, Prefixed: true})
		}
	}
	for _, id := range ids {
		foreign = append(foreign, provider.Foreign{Name: id, Running: true})
	}
	return owned, foreign, nil
}

func listed(ctx context.Context, client Client, id string) (bool, error) {
	ids, err := client.List(ctx)
	return slices.Contains(ids, id), err
}

// newGUID returns a random version 4 GUID in wsb's lowercase form.
func newGUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
