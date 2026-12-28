//go:build windows

package winhost

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// A per-user temporary directory is owned by, and writable by, the ordinary
// user the VM host configuration must constrain.
func TestCheckProtectedRejectsUserWritableConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vmhost.json")
	if err := os.WriteFile(path, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := CheckProtected(path); err == nil {
		t.Fatal("user-writable VM host configuration accepted")
	}
	if err := CheckProtected("vmhost.json"); err == nil {
		t.Fatal("relative protected path accepted")
	}
}

func TestSetupAccess(t *testing.T) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := user.User.Sid
	for _, tc := range []struct {
		name, extra          string
		parent, binary, home bool
	}{
		{"private", "", true, true, true},
		{"shared-read", "(A;;FR;;;BU)", true, true, false},
		{"inheritable", "(A;OICIIO;FA;;;BU)", true, true, false},
		{"shared-write", "(A;;FW;;;BU)", true, false, false},
		{"delete-child", "(A;;0x40;;;BU)", false, false, false},
		{"rename", "(A;;SD;;;BU)", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "policy")
			if err := createDirectory(dir, "D:P(A;OICI;FA;;;"+sid.String()+")"+tc.extra); err != nil {
				t.Fatal(err)
			}
			for policy, want := range map[accessPolicy]bool{protectedParent: tc.parent, protectedEntry: tc.binary, privateHome: tc.home} {
				if err := checkAccess(dir, policy, sid); (err == nil) != want {
					t.Fatalf("policy %d wanted access %v, got %v", policy, want, err)
				}
			}
		})
	}
}

func TestSetupPathBoundary(t *testing.T) {
	for _, path := range []string{"", "bin", `C:\`, `C:\bin\..\program`, `D:\directory:stream`, `\\server\share\binary`, `\\?\D:\bin`} {
		if CheckElevationSource(path) == nil || EnsurePrivateDir(path) == nil {
			t.Fatal("accepted an unsafe setup path")
		}
	}
}
