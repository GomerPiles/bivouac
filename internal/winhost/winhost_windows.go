//go:build windows

// Package winhost holds Windows host checks shared by Windows-hosted providers:
// administrator-protected storage, private staging directories and system
// OpenSSH resolution. It contacts no VM engine.
package winhost

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"
)

// trustedInstaller is the servicing stack's service SID. It owns system
// locations such as volume roots and Program Files, and only that service
// runs with it, so it is as trusted as SYSTEM here.
const trustedInstaller = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"

func administrative(sid *windows.SID) bool {
	return sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) || sid.IsWellKnown(windows.WinLocalSystemSid) || sid.String() == trustedInstaller
}

// CheckProtected requires an administrator-only file or directory whose
// ancestors cannot rename, replace or re-permission it. Privileged code uses
// it to refuse input that the normal-user side it limits could edit.
func CheckProtected(path string) error {
	if !filepath.IsAbs(path) || strings.HasPrefix(path, `\\`) {
		return errors.New("protected path must be local and absolute")
	}
	path = filepath.Clean(path)
	if err := checkAccess(path, protectedEntry, nil); err != nil {
		return err
	}
	return CheckProtectedParents(path)
}

// CheckProtectedParents checks only the ancestors of path, before privileged
// code creates path itself.
func CheckProtectedParents(path string) error {
	if !filepath.IsAbs(path) || strings.HasPrefix(path, `\\`) {
		return errors.New("protected path must be local and absolute")
	}
	path = filepath.Clean(path)
	for current := filepath.Dir(path); ; current = filepath.Dir(current) {
		if err := checkAccess(current, protectedParent, nil); err != nil {
			return err
		}
		if current == filepath.Dir(current) {
			return nil
		}
	}
}

type accessPolicy int

const (
	protectedParent accessPolicy = iota
	protectedEntry
	privateHome
)

func checkAccess(path string, policy accessPolicy, user *windows.SID) error {
	text, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attributes, err := windows.GetFileAttributes(text)
	if err != nil {
		return err
	}
	if attributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return errors.New("protected path is a reparse point")
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	trusted := func(sid *windows.SID) bool {
		return administrative(sid) || user != nil && user.Equals(sid)
	}
	if !trusted(owner) {
		return errors.New("untrusted storage owner")
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return errors.New("protected storage requires an explicit access policy")
	}
	const fileDeleteChild = 0x0040
	write := uint32(windows.GENERIC_ALL | windows.WRITE_DAC | windows.WRITE_OWNER | fileDeleteChild)
	// Creating an unrelated child in a parent cannot replace a protected
	// entry. DELETE on a non-volume ancestor can rename the entire chain;
	// a volume root itself is not a renameable filesystem entry.
	if filepath.Clean(path) != filepath.VolumeName(path)+string(filepath.Separator) {
		write |= windows.DELETE
	}
	if policy != protectedParent {
		write |= windows.GENERIC_WRITE | windows.DELETE | windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA | windows.FILE_WRITE_EA | windows.FILE_WRITE_ATTRIBUTES
	}
	for index := uint32(0); index < uint32(acl.AceCount); index++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err = windows.GetAce(acl, index, &ace); err != nil {
			return err
		}
		if (policy != privateHome && ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0) || ace.Header.AceType == windows.ACCESS_DENIED_ACE_TYPE {
			continue
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return errors.New("unsupported protected storage access entry")
		}
		if policy != privateHome && uint32(ace.Mask)&write == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) // #nosec G103 -- GetAce returns a validated ACCESS_ALLOWED_ACE whose trailing field is the variable-length SID.
		if !trusted(sid) {
			return errors.New("storage permits access by another account")
		}
	}
	return nil
}

// CheckElevationSource requires a local executable and a containing directory
// writable only by this account or administrators. Check each parent before
// inspecting children so a junction cannot redirect a later lookup.
func CheckElevationSource(exe string) error {
	return userPath(exe, false)
}

// EnsurePrivateDir creates missing directories with a private DACL. Refuse
// existing shared storage without changing its owner or permissions.
func EnsurePrivateDir(dir string) error {
	return userPath(dir, true)
}

func userPath(path string, home bool) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(filepath.VolumeName(path)) != 2 ||
		len(path) <= 3 || !filepath.IsLocal(path[3:]) || strings.ContainsAny(path[3:], ":\r\n") {
		return errors.New("expected an absolute local path")
	}
	root, err := windows.UTF16PtrFromString(path[:3])
	if err != nil || windows.GetDriveType(root) != windows.DRIVE_FIXED {
		return errors.New("expected a fixed drive")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sid := user.User.Sid
	current := path[:3]
	if err := checkAccess(current, protectedParent, sid); err != nil {
		return err
	}
	parts := strings.Split(path[3:], string(filepath.Separator))
	if !home && len(parts) < 2 {
		return errors.New("install in a dedicated directory")
	}
	for i, part := range parts {
		current = filepath.Join(current, part)
		policy := protectedParent
		switch {
		case !home && i >= len(parts)-2:
			policy = protectedEntry
		case home && i == len(parts)-1:
			policy = privateHome
		}
		err = checkAccess(current, policy, sid)
		if home && errors.Is(err, os.ErrNotExist) {
			if err := privateDir(current, sid); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
			err = checkAccess(current, policy, sid)
		}
		if err != nil {
			return err
		}
	}
	info, err := os.Lstat(path)
	if err != nil || (home && !info.IsDir()) || (!home && !info.Mode().IsRegular()) {
		return errors.New("unexpected storage type")
	}
	return nil
}

func privateDir(path string, user *windows.SID) error {
	return createDirectory(path, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;"+user.String()+")")
}

// CreateAdminDir exclusively creates protected storage. Set the owner at
// creation even when local policy chooses the individual administrator.
func CreateAdminDir(path string) error {
	if err := CheckProtectedParents(path); err != nil {
		return err
	}
	return createDirectory(path, "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
}

func createDirectory(path, sddl string) error {
	text, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	return windows.CreateDirectory(text, &sa)
}

// WriteAdminFile publishes a new file in a protected directory before the
// service is registered. Deny opens until the contents have been flushed.
func WriteAdminFile(path string, data []byte) error {
	if err := CheckProtected(filepath.Dir(path)); err != nil {
		return err
	}
	text, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)")
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	h, err := windows.CreateFile(text, windows.GENERIC_WRITE, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(h), path)
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		return errors.Join(err, os.Remove(path))
	}
	return nil
}

// PrivateDirectory creates a normal-user staging directory with explicit
// Windows ACLs before any JIT bytes are written. Windows ignores Unix mode bits.
func PrivateDirectory(base string) (string, error) {
	dir, err := os.MkdirTemp(base, "bivouac-transfer-")
	if err != nil {
		return "", err
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		_ = os.Remove(dir)
		return "", err
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + user.User.Sid.String() + ")")
	if err != nil {
		_ = os.Remove(dir)
		return "", err
	}
	acl, _, err := sd.DACL()
	if err == nil {
		err = windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
	}
	if err != nil {
		_ = os.Remove(dir)
		return "", err
	}
	return dir, nil
}

// OpenSSH resolves system OpenSSH instead of an ambient PATH.
func OpenSSH() (ssh, scp string, err error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return "", "", err
	}
	return filepath.Join(system, "OpenSSH", "ssh.exe"), filepath.Join(system, "OpenSSH", "scp.exe"), nil
}
