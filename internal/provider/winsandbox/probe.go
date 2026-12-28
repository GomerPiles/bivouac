package winsandbox

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/GomerPiles/bivouac/internal/provider"
)

// Probe uses the normal guest path with networking disabled and an empty
// delivery instead of a registration. Leave uncertain cleanup recorded.
func Probe(ctx context.Context, opts Options) (err error) {
	id, err := newGUID()
	if err != nil {
		return err
	}
	opts.ControllerID = id
	opts.Name = "sandboxlab"
	p, err := New(opts)
	if err != nil {
		return err
	}
	p.offline = true
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if err = p.Activate(ctx); err != nil {
		return err
	}
	owned, foreign, err := p.List(ctx)
	if err != nil {
		return err
	}
	if len(owned)+len(foreign) != 0 {
		return errors.New("sandbox slot is occupied or a previous check needs cleanup")
	}
	name := p.prefix() + id
	spec := provider.Spec{Name: name, MemoryMB: opts.MemoryMB, Meta: provider.Metadata{ControllerID: id, InstanceID: id, CreatedAt: time.Now().UTC().Format(time.RFC3339)}}
	if err = p.Create(ctx, spec); err != nil {
		return err
	}
	defer func() {
		clean, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		err = errors.Join(err, p.Delete(clean, name))
	}()
	if err = p.Start(ctx, name, io.Discard); err != nil {
		return err
	}
	if err = p.WaitReady(ctx, name); err != nil {
		return err
	}
	st, err := p.RunnerStatus(ctx, name)
	if err != nil || st.State != provider.RunnerAbsent {
		return errors.New("expected a fresh Sandbox with no registered listener")
	}
	if err := p.deliver(ctx, name, nil, smokeCode); err != nil {
		return err
	}
	st, err = p.RunnerStatus(ctx, name)
	if err != nil || st.State != provider.RunnerExited || st.ExitCode != 0 {
		return errors.New("sandbox runner failed the offline launch check")
	}
	return nil
}
