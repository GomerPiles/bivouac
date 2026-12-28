package winsandbox

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/provider"
	"github.com/GomerPiles/bivouac/internal/wsb"
)

func TestDeliveryRejectsInvalidPaddingAndDeadGuest(t *testing.T) {
	f := newFixture(t)
	f.client.exec = func() (uint32, error) { return keyTag | 0x10000, nil }
	if _, err := readPublic(t.Context(), f.client, foreignID); err == nil {
		t.Fatal("nonzero padding accepted")
	}
	f.client.exec = func() (uint32, error) { return 0, wsb.ErrNotRunning }
	if err := f.p.waitGuest(t.Context(), f.client, foreignID, readyCode); !errors.Is(err, wsb.ErrNotRunning) {
		t.Fatal("dead guest not reported", err)
	}
}

func TestInteractiveDelivery(t *testing.T) {
	key, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	f := newFixture(t)
	rec := f.create(t, instance)
	ctx := t.Context()
	if err := f.p.Start(ctx, instance, io.Discard); err != nil {
		t.Fatal(err)
	}
	status := uint32(runningCode)
	cancelled := false
	f.client.exec = func() (uint32, error) {
		last := f.client.calls[len(f.client.calls)-1]
		args := strings.Fields(last)
		switch args[len(args)-1] {
		case "0":
			if strings.Contains(last, "cmd.exe") {
				return 0, nil
			}
		case "bootstrap":
			if !strings.Contains(strings.Join(f.client.calls, " "), "connect "+rec.SandboxID) {
				t.Fatal("missing desktop connection")
			}
			return 0, nil
		case "delivery":
			if _, err := os.Stat(filepath.Join(f.p.input(instance), "delivery.ready")); err == nil {
				return acceptedCode, nil
			}
			return readyCode, nil
		case "stop":
			cancelled = true
			return 0, nil
		case "status":
			code := status
			if cancelled {
				status = exitTag | 3
			}
			return code, nil
		}
		i, err := strconv.Atoi(args[len(args)-1])
		if err != nil || !strings.Contains(last, "sandbox public ") {
			t.Fatal("unexpected guest command")
		}
		return publicChunk(key.PublicKey().Bytes(), i)
	}
	if err := f.p.WaitReady(ctx, instance); err != nil {
		t.Fatal(err)
	}
	if f.p.StartRunner(ctx, instance, nil) == nil {
		t.Fatal("empty production delivery accepted")
	}
	payload := make([]byte, 128)
	rand.Read(payload)
	if err := f.p.StartRunner(ctx, instance, payload); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(f.p.input(instance), "delivery.bin")
	envelope, err := os.ReadFile(file)
	if err != nil || bytes.Contains(envelope, payload) || strings.Contains(strings.Join(f.client.calls, " "), string(payload)) {
		t.Fatal("invalid delivery or exposed payload")
	}
	message, err := openDelivery(key, envelope)
	if err != nil || !bytes.Equal(message, payload) {
		t.Fatal("incorrect delivery")
	}
	envelope[0] ^= 1
	if _, err := openDelivery(key, envelope); err == nil {
		t.Fatal("accepted modified delivery")
	}
	restarted, err := New(f.p.opts)
	if err != nil {
		t.Fatal(err)
	}
	if restarted.StartRunner(ctx, instance, payload) == nil {
		t.Fatal("repeated delivery after restart")
	}
	if err := f.p.StopRunner(ctx, instance); err != nil || !cancelled || status != exitTag|3 {
		t.Fatal("stop did not wait", err)
	}
	if err := f.p.Delete(ctx, instance); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(file); !os.IsNotExist(err) {
		t.Fatal("delivery left after teardown")
	}
}

func TestStatusCodes(t *testing.T) {
	for _, s := range []provider.RunnerStatus{
		{State: provider.RunnerAbsent}, {State: provider.RunnerStarting},
		{State: provider.RunnerListening}, {State: provider.RunnerRunning},
		{State: provider.RunnerExited, ExitCode: 7},
	} {
		code, err := encodeStatus(s)
		got, decodeErr := decodeStatus(code)
		if err != nil || decodeErr != nil || got.State != s.State || got.ExitCode != s.ExitCode {
			t.Fatal("invalid status round trip", s.State)
		}
	}
	for _, code := range []uint32{0, 1, keyTag, exitTag | 0x10000} {
		if _, err := decodeStatus(code); err == nil {
			t.Fatal("unexpected status code accepted")
		}
	}
}

func TestHardwareRequiredBeforeRegistration(t *testing.T) {
	f := newFixture(t)
	f.client.exec = func() (uint32, error) { return softwareCode, nil }
	if err := f.p.waitGuest(t.Context(), f.client, foreignID, readyCode); err == nil || !strings.Contains(err.Error(), "Direct3D") {
		t.Fatal("GPU guest admitted without hardware")
	}
	f.p.opts.GPU = false
	if err := f.p.waitGuest(t.Context(), f.client, foreignID, readyCode); err != nil {
		t.Fatal(err)
	}
}
