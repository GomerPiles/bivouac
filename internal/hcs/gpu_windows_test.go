//go:build windows

package hcs

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"
)

func TestSelectGPU(t *testing.T) {
	const a = "opaque-interface-A"
	const b = "another-interface-β"
	row := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) + "\r\n" }
	for _, tc := range []struct{ name, inventory, pin, want string }{
		{"single", row(a), "", a},
		{"single pin absent", row(a), b, ""},
		{"automatic", row(a) + row(b), "", a},
		{"automatic reordered", row(b) + row(a), "", a},
		{"pin wins", row(a) + row(b), b, b},
		{"duplicate", row(a) + row(a), "", ""},
		{"control tab", row("a\tb"), "", ""},
		{"selected", row(b) + row(a), strings.ToUpper(b), b},
		{"reordered", row(a) + row(b), b, b},
		{"ambiguous", row(a) + row(strings.ToUpper(a)), a, ""},
		{"empty", "", "", ""},
		{"blank", row("  "), "", ""},
		{"truncated", row(a) + "?", a, ""},
		{"control", row("a\x00b"), "", ""},
		{"invalid utf8", row("\xff"), "", ""},
		{"oversize", row(strings.Repeat("x", 4097)), "", ""},
		{"too many", row(a) + strings.Repeat(row(b), 32), a, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := selectGPU([]byte(tc.inventory), tc.pin, func(names []string) int {
				if tc.pin != "" || len(names) < 2 || names[0] != b {
					t.Fatal("unexpected preference query")
				}
				return 1
			})
			if tc.want == "" {
				if err == nil || req.Settings != nil {
					t.Fatal("ambiguous or invalid inventory accepted")
				}
				if strings.Contains(err.Error(), a) || strings.Contains(err.Error(), b) {
					t.Fatal("GPU identity in error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			gpu := req.Settings.(GPU)
			if gpu.AssignmentMode != "List" || len(gpu.AssignmentRequest) != 1 || gpu.AssignmentRequest[tc.want] != 0xffff {
				t.Fatal("unexpected GPU selection")
			}
		})
	}
}

// Exercise the installed Hyper-V inventory without creating or changing a VM.
func TestNativeGPUInventory(t *testing.T) {
	if os.Getenv("BIVOUAC_GPU_INVENTORY_TEST") != "1" {
		t.Skip("opt-in Hyper-V inventory")
	}
	_, err := GPUAssignment(t.Context(), os.Getenv("BIVOUAC_LAB_GPU_INTERFACE"))
	if err != nil {
		t.Fatal(err)
	}
}

func TestCancelledInventory(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := GPUAssignment(ctx, ""); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
