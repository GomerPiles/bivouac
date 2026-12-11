package linuxguest

import (
	"testing"
	"time"
)

func TestHostClockOnTheKernelCommandLine(t *testing.T) {
	const pinned = "root=PARTUUID=fae547bb-4216-4aee-853e-91e653bc3459 rootfstype=ext4 rootwait ro quiet cloud-init=disabled"
	now := time.Date(2026, 12, 11, 15, 2, 9, 123e6, time.UTC)
	booted := LaunchCommandLine(pinned, now)
	if got, ok, err := hostClock(booted); err != nil || !ok || !got.Equal(now) {
		t.Fatal("host clock round trip", got, ok, err)
	}
	if got, ok := PinnedCommandLine(booted); !ok || got != pinned {
		t.Fatal("pinned command line", got, ok)
	}
	if _, ok, err := hostClock(pinned); err != nil || ok {
		t.Fatal("EFI boot named a host clock", err)
	}
	if !HasClockWord(booted) || HasClockWord(pinned) {
		t.Fatal("clock word detection")
	}
	for name, cmdline := range map[string]string{
		"twice":    booted + " bivouac.clock=1765465329123",
		"empty":    pinned + " bivouac.clock=",
		"negative": pinned + " bivouac.clock=-1",
		"signed":   pinned + " bivouac.clock=+1765465329123",
		"text":     pinned + " bivouac.clock=now",
		"past":     pinned + " bivouac.clock=1000",
		"future":   pinned + " bivouac.clock=99999999999999",
	} {
		if _, _, err := hostClock(cmdline); err == nil {
			t.Fatal("invalid host clock accepted:", name)
		}
		if _, ok := PinnedCommandLine(cmdline); ok {
			t.Fatal("invalid launch command line accepted:", name)
		}
	}
	for name, cmdline := range map[string]string{"none": pinned, "not-last": booted + " init=/bin/sh", "return": booted + "\rinit=/bin/sh", "spaced": booted + " "} {
		if _, ok := PinnedCommandLine(cmdline); ok {
			t.Fatal("launch command line without a final host clock accepted:", name)
		}
	}
}
