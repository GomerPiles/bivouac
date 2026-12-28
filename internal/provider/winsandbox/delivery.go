package winsandbox

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/runner"
	"github.com/GomerPiles/bivouac/internal/wsb"
)

const (
	guestCLI          = "C:\\Program Files\\Bivouac\\bivouac.exe"
	inputDir          = "C:\\BivouacInput"
	maxJIT            = 128 << 10
	deliveryInfo      = "bivouac sandbox delivery"
	readyCode         = 0x12000001
	waitingCode       = 0x12000002
	acceptedCode      = 0x12000003
	smokeCode         = 0x12000004
	failedCode        = 0x12000005
	softwareCode      = 0x12000006
	invalidRunnerCode = 0x12000007
	keyTag            = 0x31000000
	absentCode        = 0x41000000
	startingCode      = 0x42000000
	listeningCode     = 0x43000000
	runningCode       = 0x44000000
	exitTag           = 0x45000000
)

func guestCommand(mode string) []string { return []string{guestCLI, "guest", "sandbox", mode} }

// wsb returns only an exit code. Each call carries three public key bytes
// tagged to distinguish missing executables and ordinary process failures.
func publicChunk(public []byte, index int) (uint32, error) {
	if len(public) != 32 || index < 0 || index >= 11 {
		return 0, errors.New("invalid sandbox public key chunk")
	}
	result := uint32(keyTag)
	for i, b := range public[3*index : min(3*index+3, len(public))] {
		result |= uint32(b) << (8 * i)
	}
	return result, nil
}

func readPublic(ctx context.Context, client Client, id string) (hpke.PublicKey, error) {
	var public [33]byte
	for i := range 11 {
		code, err := client.Exec(ctx, id, append(guestCommand("public"), strconv.Itoa(i)))
		if err != nil || code>>24 != keyTag>>24 {
			return nil, errors.New("sandbox delivery key unavailable")
		}
		for j := range 3 {
			public[i*3+j] = byte((code >> (8 * j)) & 0xff)
		}
	}
	if public[32] != 0 {
		return nil, errors.New("invalid sandbox delivery key padding")
	}
	return hpke.DHKEM(ecdh.X25519()).NewPublicKey(public[:32])
}

// No guest-writable host share. The public key is read over the recorded
// session's control channel. Only its interactive task holds the private key.
func sealDelivery(key hpke.PublicKey, jit []byte) ([]byte, error) {
	if len(jit) > maxJIT {
		return nil, errors.New("sandbox input exceeds limit")
	}
	return hpke.Seal(key, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(deliveryInfo), jit)
}

func openDelivery(key hpke.PrivateKey, data []byte) ([]byte, error) {
	if len(data) > maxJIT+128 {
		return nil, errors.New("sandbox envelope exceeds limit")
	}
	return hpke.Open(key, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(deliveryInfo), data)
}

func publishDelivery(dir string, data []byte) error {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	// The mapped filesystem can hold the envelope open and prevent renames.
	// Publish a marker after close. Exclusive creation forbids redelivery
	// even after an interrupted write or a controller restart.
	f, err := root.OpenFile("delivery.bin", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return errors.New("sandbox delivery already attempted or unavailable")
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	marker, err := root.OpenFile("delivery.ready", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	return marker.Close()
}

func (p *Provider) input(name string) string { return filepath.Join(p.opts.Dir, name+".input") }

func (p *Provider) session(ctx context.Context, name string) (Client, string, error) {
	rec, err := p.owned(name)
	if err != nil {
		return nil, "", err
	}
	if !rec.Staged || rec.previousBoot(p.boot) {
		return nil, "", provider.ErrNotOwned
	}
	c, err := p.wsb()
	if err != nil {
		return nil, "", err
	}
	running, err := listed(ctx, c, rec.SandboxID)
	if err != nil {
		return nil, "", provider.GuestAgentUnavailable
	}
	if !running {
		return nil, "", provider.ErrNotFound
	}
	return c, rec.SandboxID, nil
}

func (p *Provider) waitGuest(ctx context.Context, c Client, id string, want uint32) error {
	for {
		code, err := c.Exec(ctx, id, guestCommand("delivery"))
		if errors.Is(err, wsb.ErrNotRunning) {
			return err
		}
		if err == nil && code == invalidRunnerCode {
			return runner.Invalid(errors.New("sandbox listener version check failed"))
		}
		if err == nil && code == softwareCode {
			if p.opts.GPU {
				return errors.New("hardware Direct3D 12 unavailable on the Sandbox desktop. Check the host graphics driver and Sandbox vGPU policy")
			}
			code = readyCode
		}
		if err == nil && code == want {
			return nil
		}
		if err == nil && code != waitingCode && code != readyCode {
			return errors.New("sandbox guest rejected delivery or failed to start the listener")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.poll):
		}
	}
}

func (p *Provider) StartRunner(ctx context.Context, name string, jit []byte) error {
	if len(jit) == 0 || len(jit) > maxJIT {
		return errors.New("invalid sandbox JIT size")
	}
	return p.deliver(ctx, name, jit, acceptedCode)
}

func (p *Provider) deliver(ctx context.Context, name string, jit []byte, want uint32) error {
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	c, id, err := p.session(ctx, name)
	if err != nil {
		return err
	}
	key, err := readPublic(ctx, c, id)
	if err != nil {
		return err
	}
	data, err := sealDelivery(key, jit)
	if err != nil {
		return err
	}
	if err = publishDelivery(p.input(name), data); err != nil {
		return err
	}
	return p.waitGuest(ctx, c, id, want)
}

func (p *Provider) StopRunner(ctx context.Context, name string) error {
	c, id, err := p.session(ctx, name)
	if err != nil {
		return err
	}
	code, err := c.Exec(ctx, id, guestCommand("stop"))
	if err != nil || code != 0 {
		return errors.New("sandbox listener cancellation failed")
	}
	// The guest command only marks cancellation. Let the interactive task
	// deliver Ctrl+C before the manager tears down the desktop.
	for {
		st, err := p.RunnerStatus(ctx, name)
		if err != nil {
			return err
		}
		if st.State == provider.RunnerExited || st.State == provider.RunnerAbsent {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(p.poll):
		}
	}
}

func (p *Provider) RunnerStatus(ctx context.Context, name string) (provider.RunnerStatus, error) {
	c, id, err := p.session(ctx, name)
	if err != nil {
		return provider.RunnerStatus{}, err
	}
	code, err := c.Exec(ctx, id, guestCommand("status"))
	if err != nil {
		return provider.RunnerStatus{}, provider.GuestAgentUnavailable
	}
	return decodeStatus(code)
}

func encodeStatus(s provider.RunnerStatus) (uint32, error) {
	switch s.State {
	case provider.RunnerAbsent:
		return absentCode, nil
	case provider.RunnerStarting:
		return startingCode, nil
	case provider.RunnerListening:
		return listeningCode, nil
	case provider.RunnerRunning:
		return runningCode, nil
	case provider.RunnerExited:
		if s.ExitCode < 0 || s.ExitCode > 65535 {
			return exitTag | 1, nil
		}
		return exitTag | uint32(s.ExitCode), nil
	}
	return 0, errors.New("unknown sandbox listener state")
}

func decodeStatus(code uint32) (provider.RunnerStatus, error) {
	var s provider.RunnerStatus
	switch code {
	case absentCode:
		s.State = provider.RunnerAbsent
	case startingCode:
		s.State = provider.RunnerStarting
	case listeningCode:
		s.State = provider.RunnerListening
	case runningCode:
		s.State = provider.RunnerRunning
	default:
		if code&0xffff0000 != exitTag {
			return s, errors.New("invalid sandbox listener status")
		}
		s.State = provider.RunnerExited
		s.ExitCode = int(code & 65535)
	}
	return s, nil
}
