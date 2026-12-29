//go:build windows

package hcsvm

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/winrunner"
)

func (p *Provider) verifyGPU(epoch uint64, out []byte) error {
	var proof winrunner.GPUProof
	var reason string
	switch {
	case json.Unmarshal(out, &proof) != nil:
		reason = "invalid guest D3D12 readiness reply"
	case proof.SoftwareOnly:
		reason = "Windows guest sees only software adapters. Check GPU-PV assignment and the guest display driver"
	case !proof.HardwareD3D12:
		reason = "Windows guest could not create a hardware D3D12 device. Check the guest display driver"
	}
	p.gpuResult(epoch, reason)
	if reason != "" {
		return errors.New(reason)
	}
	return nil
}

func (p *Provider) gpuAttempt() uint64 {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.gpuEpoch
}

// Caller holds mu.
func (p *Provider) clearGPUFailure() {
	p.gpuDelay = 0
	p.gpuRetry = time.Time{}
	p.gpuReason = ""
}

// One failure invalidates all sibling attempts. Their late results must
// neither escalate this outage nor clear it before a fresh retry succeeds.
func (p *Provider) gpuResult(epoch uint64, reason string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if epoch != p.gpuEpoch || p.now().Before(p.gpuRetry) {
		return
	}
	if reason == "" {
		p.clearGPUFailure()
		return
	}
	p.gpuEpoch++
	p.gpuDelay = min(15*time.Minute, max(time.Minute, 2*p.gpuDelay))
	p.gpuRetry = p.now().Add(p.gpuDelay)
	p.gpuReason = reason + ". Retry after " + p.gpuRetry.UTC().Format(time.RFC3339)
}

func (p *Provider) Admission() provider.Admission {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.now().Before(p.gpuRetry) {
		return provider.Admission{Blocked: true, Reason: p.gpuReason}
	}
	return provider.Admission{}
}
