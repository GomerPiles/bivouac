package winsandbox

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFreshReceiptIsSingleUse(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Bivouac", "Delivery")
	if err := createReceipt(dir); err != nil {
		t.Fatal(err)
	}
	if err := createReceipt(dir); !errors.Is(err, os.ErrExist) {
		t.Fatal("reused guest delivery directory", err)
	}
}
