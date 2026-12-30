package vzbuild

import (
	"io"
	"time"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/guesttune"
	"github.com/GomerPiles/bivouac/internal/paths"
)

// DefaultSettleTimeout bounds each wait for a preparing guest to go idle.
const DefaultSettleTimeout = 15 * time.Minute

// PrepareOptions select a macOS baseline preparation. Guest commands come only
// from guesttune's fixed profile; there is no raw command input.
type PrepareOptions struct {
	Layout         paths.Layout
	Source, Target string
	Replace        bool
	// LiveSwap prepares while the daemon keeps serving jobs and atomically swaps
	// the baseline under the store's baseline lock, retaining the previous
	// baseline for rollback.
	LiveSwap      bool
	Profile       guesttune.Options
	CPU, MemoryGB int
	Network       config.VZNetwork
	SettleTimeout time.Duration
	// Progress receives one line per step; nil discards it.
	Progress io.Writer
}

// PrepareReport summarizes what a preparation did.
type PrepareReport struct {
	Plan    guesttune.Plan
	OSBuild string
	// Settled is how long each boot took to go idle; TimedOut marks a boot
	// captured without reaching idle.
	Settled  [2]time.Duration
	TimedOut [2]bool
	// StillRunning lists disabled services that had a process after the
	// reboot, such as ones System Integrity Protection keeps.
	StillRunning []string
}
