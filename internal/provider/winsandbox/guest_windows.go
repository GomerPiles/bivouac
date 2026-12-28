package winsandbox

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/GomerPiles/bivouac/internal/runner"
	"github.com/GomerPiles/bivouac/internal/winrunner"
)

const receiptDir = "C:\\ProgramData\\Bivouac\\Delivery"

// Guest implements the fixed wsb entry points. Replies carry only public
// key chunks or bounded status codes, never process output.
func Guest(ctx context.Context, args []string) (uint32, error) {
	if len(args) > 0 && (args[0] == "public" || args[0] == "delivery") && !winrunner.SandboxSystem() {
		return 0, errors.New("sandbox control requires SYSTEM")
	}
	if len(args) == 2 && args[0] == "public" {
		index, err := strconv.Atoi(args[1])
		if err != nil {
			return 0, errors.New("invalid chunk index")
		}
		key, err := readBounded(filepath.Join(receiptDir, "public"), 32)
		if err != nil {
			return 0, err
		}
		return publicChunk(key, index)
	}
	if len(args) == 1 {
		switch args[0] {
		case "bootstrap":
			err := Bootstrap(ctx)
			var failure bootstrapFailure
			if errors.As(err, &failure) {
				return uint32(failure), nil
			}
			return 0, err
		case "listen":
			return 0, listen(ctx)
		case "delivery":
			for _, v := range []struct {
				file string
				code uint32
			}{{"runner.invalid", invalidRunnerCode}, {"failed", failedCode}, {"smoke", smokeCode}, {"accepted", acceptedCode}, {"public", readyCode}} {
				if _, err := os.Stat(filepath.Join(receiptDir, v.file)); err == nil {
					if v.code == readyCode {
						if _, err := os.Stat(filepath.Join(receiptDir, "hardware")); errors.Is(err, os.ErrNotExist) {
							return softwareCode, nil
						} else if err != nil {
							return 0, err
						}
					}
					return v.code, nil
				}
			}
			return waitingCode, nil
		case "stop":
			return 0, winrunner.StopSandbox(ctx)
		case "status":
			st, err := winrunner.SandboxStatus()
			if err != nil {
				return 0, err
			}
			return encodeStatus(st)
		}
	}
	return 0, errors.New("invalid Sandbox guest operation")
}

func readBounded(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(data)) > max {
		return nil, errors.New("invalid sandbox delivery size")
	}
	return data, nil
}

// A fresh Sandbox has no Bivouac directory until the first task starts.
// Only the parent may already exist. Delivery is single-use.
func createReceipt(dir string) error {
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		return err
	}
	return os.Mkdir(dir, 0700)
}

func listen(ctx context.Context) (err error) {
	if !winrunner.SandboxInstalled() {
		return errors.New("sandbox requires the installed interactive task")
	}
	if err = createReceipt(receiptDir); err != nil {
		return err
	}
	defer func() {
		if err != nil {
			marker := "failed"
			if runner.IsInvalid(err) {
				marker = "runner.invalid"
			}
			_ = os.WriteFile(filepath.Join(receiptDir, marker), nil, 0600)
		}
	}()
	version, err := readBounded(filepath.Join(inputDir, "runner.version"), 32)
	if err != nil {
		return err
	}
	if err = winrunner.SandboxReady(ctx, string(version)); err != nil {
		return err
	}
	if winrunner.SandboxGPU() {
		if err := os.WriteFile(filepath.Join(receiptDir, "hardware"), nil, 0600); err != nil {
			return err
		}
	}
	jit, err := receive(ctx)
	if err != nil {
		return err
	}
	if len(jit) == 0 {
		if err := winrunner.ProbeSandbox(ctx); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(receiptDir, "smoke"), nil, 0600)
	}
	defer clear(jit)
	if err = os.WriteFile(filepath.Join(receiptDir, "accepted"), nil, 0600); err != nil {
		return err
	}
	return winrunner.RunSandbox(ctx, jit)
}

func receive(ctx context.Context) ([]byte, error) {
	key, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		return nil, err
	}
	tmp := filepath.Join(receiptDir, "public.new")
	if err = os.WriteFile(tmp, key.PublicKey().Bytes(), 0600); err != nil {
		return nil, err
	}
	if err = os.Rename(tmp, filepath.Join(receiptDir, "public")); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	for {
		_, err := os.Stat(filepath.Join(inputDir, "delivery.ready"))
		if err == nil {
			data, err := readBounded(filepath.Join(inputDir, "delivery.bin"), maxJIT+128)
			if err != nil {
				return nil, err
			}
			return openDelivery(key, data)
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, errors.New("cannot read sandbox delivery")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}
