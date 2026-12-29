package driverimage

import (
	"slices"
	"testing"
)

func TestSharedDriverPackage(t *testing.T) {
	paths := addPackage(nil, "display.inf")
	paths = addPackage(paths, "DISPLAY.inf")
	paths = addPackage(paths, "other.inf")
	if !slices.Equal(paths, []string{"display.inf", "other.inf"}) {
		t.Fatal("incorrect package set")
	}
}
