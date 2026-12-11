package linuxguest

import (
	"errors"
	"strconv"
	"strings"
	"time"
)

// clockWord names the host time a direct boot passes on the kernel command
// line, in Unix milliseconds. The VM helper appends it at each launch.
const clockWord = "bivouac.clock="

// LaunchCommandLine appends the host time to a pinned direct-boot command line.
func LaunchCommandLine(pinned string, now time.Time) string {
	return pinned + " " + clockWord + strconv.FormatInt(now.UnixMilli(), 10)
}

// PinnedCommandLine reverses LaunchCommandLine: it returns the pinned part of
// a booted guest's command line, or false unless exactly one valid host time
// ends it.
func PinnedCommandLine(booted string) (string, bool) {
	pinned, word, found := strings.Cut(booted, " "+clockWord)
	if !found || strings.Contains(pinned, clockWord) {
		return "", false
	}
	if _, ok, err := hostClock(clockWord + word); err != nil || !ok || !clockDigits(word) {
		return "", false
	}
	return pinned, true
}

// HasClockWord reports a pinned command line that already names a host time.
func HasClockWord(cmdline string) bool { return strings.Contains(cmdline, clockWord) }

// Plausible host times: the guest refuses anything outside them.
var (
	minClock = time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	maxClock = time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)
)

// hostClock returns the host time on a kernel command line, or false when
// the guest booted without one (EFI). Exactly one bounded word is accepted.
func hostClock(cmdline string) (time.Time, bool, error) {
	var found []string
	for _, word := range strings.Fields(cmdline) {
		if value, ok := strings.CutPrefix(word, clockWord); ok {
			found = append(found, value)
		}
	}
	if len(found) == 0 {
		return time.Time{}, false, nil
	}
	ms, err := strconv.ParseInt(found[0], 10, 64)
	if len(found) != 1 || err != nil || !clockDigits(found[0]) {
		return time.Time{}, false, errors.New("invalid host clock on the kernel command line")
	}
	t := time.UnixMilli(ms).UTC()
	if t.Before(minClock) || t.After(maxClock) {
		return time.Time{}, false, errors.New("implausible host clock on the kernel command line")
	}
	return t, true, nil
}

// clockDigits accepts 1..16 ASCII digits and nothing else.
func clockDigits(value string) bool {
	if len(value) == 0 || len(value) > 16 {
		return false
	}
	for _, c := range []byte(value) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}
