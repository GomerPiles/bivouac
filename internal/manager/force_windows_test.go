package manager

import (
	"strings"
	"testing"
)

func TestForceBlocksAdmission(t *testing.T) {
	h := newHarness(t, nil)
	h.m.accepting.Store(true)
	force, err := h.files.RequestForce(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = force.Release() }()
	if _, err := h.m.launch(t.Context(), "macos", 1, false); err == nil || !strings.Contains(err.Error(), "forced shutdown") || len(h.store.List()) != 0 {
		t.Fatal("force failed to prevent admission", err)
	}
}
