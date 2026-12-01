package wsb

import (
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

// CommandLineToArgvW must recover every argument the builder quoted.
func TestCommandLineRoundTrip(t *testing.T) {
	for name, tc := range commandLineCases {
		t.Run(name, func(t *testing.T) {
			got, err := windows.DecomposeCommandLine(tc.want)
			if err != nil || !slices.Equal(got, tc.argv) {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}
