package imagefactory

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLayoutInventoryVerification(t *testing.T) {
	for _, change := range []string{"none", "missing", "changed", "extra"} {
		t.Run(change, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "fixture.bin")
			if err := os.WriteFile(path, []byte("before"), 0600); err != nil {
				t.Fatal(err)
			}
			files, size, err := inventoryLayout(t.Context(), root)
			if err != nil || size != 6 || len(files) != 1 || files[0].Path != "fixture.bin" || files[0].SHA256 != hashBytes([]byte("before")) {
				t.Fatalf("inventory: %v", err)
			}
			lock, err := layoutLock(files)
			if err != nil {
				t.Fatal(err)
			}
			switch change {
			case "missing":
				err = os.Remove(path)
			case "changed":
				err = os.WriteFile(path, []byte("after!"), 0600)
			case "extra":
				err = os.WriteFile(filepath.Join(root, "extra.bin"), nil, 0600)
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, _, err := verifyLayout(t.Context(), root, lock); (err == nil) != (change == "none") {
				t.Fatalf("verify layout: %v", err)
			}
		})
	}
}
