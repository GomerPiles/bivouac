//go:build !darwin && !windows

package presence

// NewSampler returns ErrUnsupported on hosts without a presence sampler.
func NewSampler() (Sampler, error) { return nil, ErrUnsupported }
