package config

import (
	"testing"
	"time"
)

func TestPresenceDefaultsAndModes(t *testing.T) {
	// Off by default.
	base, err := Parse([]byte(Example))
	if err != nil {
		t.Fatal(err)
	}
	if base.Presence.Enabled {
		t.Fatal("presence should be opt-in (disabled by default)")
	}

	// Enabled with defaults.
	c, err := Parse([]byte(Example + "\n[presence]\nenabled = true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !c.Presence.Enabled || !c.Presence.ResumeOnLock || c.Presence.IdleAfter.Duration != 10*time.Minute || c.Presence.LockGrace.Duration != 30*time.Second || c.Presence.OnActive != PresenceDrain {
		t.Fatalf("unexpected presence defaults: %+v", c.Presence)
	}

	// Explicit lock-only mode (idle_after = 0s, lock_grace = 0s, on_active = stop).
	lockOnly, err := Parse([]byte(Example + "\n[presence]\nenabled = true\nidle_after = \"0s\"\nlock_grace = \"0s\"\non_active = \"stop\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if lockOnly.Presence.IdleAfter.Duration != 0 || lockOnly.Presence.LockGrace.Duration != 0 || !lockOnly.Presence.ResumeOnLock || lockOnly.Presence.OnActive != PresenceStop {
		t.Fatalf("unexpected lock-only config: %+v", lockOnly.Presence)
	}

	// Explicit idle-only mode (resume_on_lock = false).
	idleOnly, err := Parse([]byte(Example + "\n[presence]\nenabled = true\nresume_on_lock = false\nidle_after = \"15m\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if idleOnly.Presence.ResumeOnLock || idleOnly.Presence.IdleAfter.Duration != 15*time.Minute {
		t.Fatalf("unexpected idle-only config: %+v", idleOnly.Presence)
	}
}

func TestPresenceValidationRejects(t *testing.T) {
	cases := map[string]string{
		"neither idle nor lock":    "\n[presence]\nenabled = true\nidle_after = \"0s\"\nresume_on_lock = false\n",
		"bad on_active":            "\n[presence]\nenabled = true\non_active = \"off\"\n",
		"negative idle_after":      "\n[presence]\nenabled = true\nidle_after = \"-1m\"\n",
		"excessive idle_after":     "\n[presence]\nenabled = true\nidle_after = \"25h\"\n",
		"negative lock_grace":      "\n[presence]\nenabled = true\nlock_grace = \"-1s\"\n",
		"excessive lock_grace":     "\n[presence]\nenabled = true\nlock_grace = \"2h\"\n",
		"bad on_active disabled":   "\n[presence]\nenabled = false\non_active = \"bogus\"\n",
		"uppercase presence table": "\n[Presence]\nenabled = true\nresume_on_lock = false\nidle_after = \"2h\"\nlock_grace = \"10m\"\n",
		"uppercase presence key":   "\n[presence]\nEnabled = true\n",
		"uppercase cache table":    "\n[Cache]\nenabled = false\n",
	}
	for name, extra := range cases {
		if _, err := Parse([]byte(Example + extra)); err == nil {
			t.Errorf("%s: expected validation error", name)
		}
	}
}
