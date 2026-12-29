//go:build darwin

package presence

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	"github.com/ebitengine/purego"
)

const (
	cgEventSourceCombinedSession = int32(0)
	cgAnyInputEventType          = ^uint32(0)
	cfStringEncodingUTF8         = uint32(0x08000100)
	cfNumberSInt64Type           = uintptr(4)
)

// ErrNoGUISession reports that no interactive macOS WindowServer session is
// attached to this process (for example, a headless SSH or background session).
var ErrNoGUISession = errors.New("no interactive macOS GUI session available")

// darwinSampler queries CoreGraphics and IOKit through purego without cgo or
// mutable global state. Close releases the opened framework handles.
type darwinSampler struct {
	cgLib uintptr
	cfLib uintptr
	ioLib uintptr

	secondsSinceLastEvent func(int32, uint32) float64
	copySessionDict       func() uintptr

	cfRelease        func(uintptr)
	cfGetTypeID      func(uintptr) uintptr
	cfBooleanTypeID  func() uintptr
	cfBooleanValue   func(uintptr) uint8
	cfNumberTypeID   func() uintptr
	cfNumberGetValue func(uintptr, uintptr, *int64) uint8
	cfStringFromCStr func(uintptr, string, uint32) uintptr
	cfDictGetValue   func(uintptr, uintptr) uintptr

	copyAssertionsStatus func(*uintptr) int32
}

// NewSampler opens macOS CoreGraphics, CoreFoundation, and IOKit bindings.
func NewSampler() (Sampler, error) {
	cgLib, err := purego.Dlopen("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, fmt.Errorf("load CoreGraphics: %w", err)
	}
	cfLib, err := purego.Dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		_ = purego.Dlclose(cgLib)
		return nil, fmt.Errorf("load CoreFoundation: %w", err)
	}
	ioLib, err := purego.Dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		_ = purego.Dlclose(cfLib)
		_ = purego.Dlclose(cgLib)
		return nil, fmt.Errorf("load IOKit: %w", err)
	}
	s := &darwinSampler{cgLib: cgLib, cfLib: cfLib, ioLib: ioLib}
	for _, b := range []struct {
		lib  uintptr
		name string
		fn   any
	}{
		{cgLib, "CGEventSourceSecondsSinceLastEventType", &s.secondsSinceLastEvent},
		{cgLib, "CGSessionCopyCurrentDictionary", &s.copySessionDict},
		{cfLib, "CFRelease", &s.cfRelease},
		{cfLib, "CFGetTypeID", &s.cfGetTypeID},
		{cfLib, "CFBooleanGetTypeID", &s.cfBooleanTypeID},
		{cfLib, "CFBooleanGetValue", &s.cfBooleanValue},
		{cfLib, "CFNumberGetTypeID", &s.cfNumberTypeID},
		{cfLib, "CFNumberGetValue", &s.cfNumberGetValue},
		{cfLib, "CFStringCreateWithCString", &s.cfStringFromCStr},
		{cfLib, "CFDictionaryGetValue", &s.cfDictGetValue},
		{ioLib, "IOPMCopyAssertionsStatus", &s.copyAssertionsStatus},
	} {
		addr, err := purego.Dlsym(b.lib, b.name)
		if err != nil {
			_ = s.Close()
			return nil, fmt.Errorf("resolve %s: %w", b.name, err)
		}
		purego.RegisterFunc(b.fn, addr)
	}
	return s, nil
}

// Close releases the opened system framework handles.
func (s *darwinSampler) Close() error {
	var errs []error
	for _, h := range []*uintptr{&s.ioLib, &s.cfLib, &s.cgLib} {
		if *h != 0 {
			if err := purego.Dlclose(*h); err != nil {
				errs = append(errs, err)
			}
			*h = 0
		}
	}
	return errors.Join(errs...)
}

// Sample reads the current macOS session lock state, console ownership, HID
// idle duration, and display-sleep power assertions.
func (s *darwinSampler) Sample(ctx context.Context) (Sample, error) {
	if err := ctx.Err(); err != nil {
		return Sample{}, err
	}
	sessionDict := s.copySessionDict()
	if sessionDict == 0 {
		return Sample{}, ErrNoGUISession
	}
	defer s.cfRelease(sessionDict)

	// Fast User Switching: when another user owns the physical console, this
	// session's input/lock readings do not describe who is using the Mac.
	if onConsole, present := s.dictBoolOrNonZero(sessionDict, "kCGSSessionOnConsoleKey"); present && !onConsole {
		return Sample{
			LockedKnown: true,
			Locked:      false,
			BusyKnown:   true,
			Busy:        true,
			BusyReason:  "session not on console",
		}, nil
	}

	var out Sample
	out.Locked, _ = s.dictBoolOrNonZero(sessionDict, "CGSSessionScreenIsLocked")
	out.LockedKnown = true

	if secs := s.secondsSinceLastEvent(cgEventSourceCombinedSession, cgAnyInputEventType); !math.IsNaN(secs) && !math.IsInf(secs, 0) && secs >= 0 {
		out.Idle = time.Duration(secs * float64(time.Second))
		out.IdleKnown = true
	} else {
		out.ProbeErrors = append(out.ProbeErrors, "HID idle time unavailable")
	}

	busy, err := s.hasDisplaySleepAssertion()
	if err != nil {
		out.ProbeErrors = append(out.ProbeErrors, err.Error())
	} else {
		out.BusyKnown = true
		if !out.Locked && busy {
			out.Busy = true
			out.BusyReason = "display sleep prevented"
		}
	}
	return out, nil
}

func (s *darwinSampler) dictValue(dict uintptr, key string) uintptr {
	cfKey := s.cfStringFromCStr(0, key, cfStringEncodingUTF8)
	if cfKey == 0 {
		return 0
	}
	defer s.cfRelease(cfKey)
	return s.cfDictGetValue(dict, cfKey)
}

func (s *darwinSampler) dictBoolOrNonZero(dict uintptr, key string) (value, present bool) {
	val := s.dictValue(dict, key)
	if val == 0 {
		return false, false
	}
	switch s.cfGetTypeID(val) {
	case s.cfBooleanTypeID():
		return s.cfBooleanValue(val) != 0, true
	case s.cfNumberTypeID():
		var n int64
		if s.cfNumberGetValue(val, cfNumberSInt64Type, &n) != 0 {
			return n != 0, true
		}
		return false, false
	default:
		return false, false
	}
}

func (s *darwinSampler) hasDisplaySleepAssertion() (bool, error) {
	var assertions uintptr
	if rc := s.copyAssertionsStatus(&assertions); rc != 0 || assertions == 0 {
		return false, errors.New("IOPMCopyAssertionsStatus failed")
	}
	defer s.cfRelease(assertions)
	for _, key := range []string{"PreventUserIdleDisplaySleep", "NoDisplaySleepAssertion"} {
		val := s.dictValue(assertions, key)
		if val == 0 || s.cfGetTypeID(val) != s.cfNumberTypeID() {
			continue
		}
		var level int64
		if s.cfNumberGetValue(val, cfNumberSInt64Type, &level) != 0 && level > 0 {
			return true, nil
		}
	}
	return false, nil
}
