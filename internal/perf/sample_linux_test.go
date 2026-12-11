package perf

import (
	"path/filepath"
	"testing"
)

func TestReadPressureMissingFile(t *testing.T) {
	if got := readPressure(filepath.Join(t.TempDir(), "missing")); got != (pressureTotals{}) {
		t.Fatalf("missing pressure file returned %+v", got)
	}
}
