//go:build windows

package hcsvm

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/winrunner"
)

func (p *Provider) verifyGPU(out []byte) error {
	var proof winrunner.GPUProof
	var reason string
	switch {
	case json.Unmarshal(out, &proof) != nil:
		reason = "invalid guest D3D12 readiness reply"
	case proof.SoftwareOnly:
		reason = "Windows guest sees only software adapters; check GPU-PV assignment and the guest display driver"
	case !proof.HardwareD3D12:
		reason = "Windows guest could not create a hardware D3D12 device; check the guest display driver"
	}
	p.gpuResult(reason)
	if reason != "" {
		return errors.New(reason)
	}
	return nil
}

// Fresh demand can bypass the ordinary launch retry. Gate this provider's
// capacity until the next attempt, without disturbing guests already running.
func (p *Provider) gpuResult(reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if reason == "" {
		p.gpuDelay = 0
		p.gpuRetry = time.Time{}
		p.gpuReason = ""
		return
	}
	p.gpuDelay = min(15*time.Minute, max(time.Minute, 2*p.gpuDelay))
	p.gpuRetry = p.now().Add(p.gpuDelay)
	p.gpuReason = reason + "; retry after " + p.gpuRetry.UTC().Format(time.RFC3339)
}

func (p *Provider) Admission() provider.Admission {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.now().Before(p.gpuRetry) {
		return provider.Admission{Blocked: true, Reason: p.gpuReason}
	}
	return provider.Admission{}
}
