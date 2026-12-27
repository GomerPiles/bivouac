//go:build windows && amd64

package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/paths"
	"github.com/GomerPiles/bivouac/internal/setup"
)

func setupReceipt(l paths.Layout) string { return filepath.Join(l.State, "setup.sha256") }

func writeSetupReceipt(l paths.Layout, data []byte) error {
	return publishNew(setupReceipt(l), fmt.Appendf(nil, "%x\n", sha256.Sum256(data)))
}

// Resume only a wizard save that still matches byte for byte. Pool settings
// alone cannot identify changes to local paths, sizing or credential names.
func resumeSetup(l paths.Layout, pool *setup.Pool) (*config.Config, error) {
	receipt, err := readSetupFile(setupReceipt(l), sha256.Size*2+1)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("cannot read setup receipt. Inspect this installation with bivouac doctor")
	}
	data, err := readSetupFile(l.Config, 1<<20)
	if err != nil || string(receipt) != fmt.Sprintf("%x\n", sha256.Sum256(data)) {
		return nil, errors.New("saved setup configuration is missing or changed. Inspect this installation with bivouac doctor")
	}
	c, err := config.Parse(data)
	if err != nil || len(c.Providers) != 2 || (c.Providers["windows"].HCS == nil && c.Providers["windows"].WinSandbox == nil) || c.Providers["linux"].Crosvm == nil {
		return nil, errors.New("saved setup configuration is invalid. Run bivouac config validate")
	}
	saved, err := setup.PoolFromConfig(c)
	if err != nil {
		return nil, err
	}
	if pool != nil {
		// The ZIP pin is for initial installation and does not affect routing.
		saved.LinuxSHA256 = pool.LinuxSHA256
	}
	if pool != nil && !reflect.DeepEqual(*pool, saved) {
		return nil, errors.New("the supplied pool differs from the saved setup. Check the pool file and BIVOUAC_HOME")
	}
	files := control.Files{Dir: l.State}
	mode, err := files.ReadMode()
	if err != nil || mode != control.ModeOff || files.Alive() {
		return nil, errors.New("setup can resume only with CI off and the manager stopped")
	}
	return c, nil
}
