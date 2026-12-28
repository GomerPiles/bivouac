package manager

import (
	"context"
	"errors"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/state"
)

func (m *Manager) mayStartLate(name string) bool {
	p, ok := m.o.Providers[name].(interface{ MayStartLate() bool })
	return !ok || p.MayStartLate()
}

// Reserve both a shared guest slot and the configured memory for every
// running Sandbox whose ordinary reservation no longer counts.
func (m *Manager) lateSandboxes(ctx context.Context, active []*state.Instance) ([]*state.Instance, error) {
	var late []*state.Instance
	for name, pc := range m.o.Config.Providers {
		if pc.WinSandbox == nil || !m.mayStartLate(name) {
			continue
		}
		inv := m.list(ctx, name)
		if inv.err != nil {
			return nil, inv.err
		}
		tracked := recordedNames(active)
		for _, o := range inv.owned {
			if o.Running && !tracked[o.Name] {
				late = append(late, &state.Instance{Provider: name, Name: o.Name})
			}
		}
	}
	return late, nil
}

// A timed-out start can take effect after guest absence released its
// reservation. No registration was issued. Delete rechecks the recorded GUID
// and stops only that sandbox. Never act on a stale inventory alone.
func (m *Manager) reapLateSandboxes(ctx context.Context) {
	for name, pc := range m.o.Config.Providers {
		if pc.WinSandbox == nil || !m.mayStartLate(name) {
			continue
		}
		inv := m.list(ctx, name)
		if inv.err != nil {
			continue
		}
		for _, o := range inv.owned {
			if o.Running {
				m.reapLateSandbox(ctx, name, o)
			}
		}
	}
}

func (m *Manager) reapLateSandbox(ctx context.Context, name string, o provider.Owned) {
	id := o.Meta.InstanceID
	if id == "" || o.Name != config.NamePrefix+name+"-"+id || o.Meta.ControllerID != m.o.Store.ControllerID() || !m.admissionMu.TryLock() {
		return
	}
	defer m.admissionMu.Unlock()
	if _, tracked := m.o.Store.Get(id); tracked || recordedNames(m.o.Store.List())[o.Name] {
		return
	}
	m.mu.Lock()
	_, running := m.runs[id]
	m.mu.Unlock()
	if running {
		return
	}
	p := m.o.Providers[name]
	err := bounded(ctx, m.operationTimeout(p), func(c context.Context) error {
		st, err := p.Status(c, o.Name)
		if err != nil || !st.Exists || !st.Running || !st.Owned || st.Meta != o.Meta {
			return err
		}
		m.o.Log.Warn("reclaiming late Sandbox start", "name", o.Name)
		return p.Delete(c, o.Name)
	})
	if err != nil && !errors.Is(err, provider.ErrNotFound) {
		m.o.Log.Warn("reclaim late Sandbox start", "name", o.Name, "error", err)
	} else {
		m.wakePollers()
	}
}
