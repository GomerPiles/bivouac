package setup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/windows"
)

// CloudKey keeps the dedicated guest identity outside the portable assets.
func CloudKey(parent string) (privatePath, authorizedPublicKey string, err error) {
	if err := cloudDirectory(parent); err != nil {
		return "", "", err
	}
	path := filepath.Join(parent, "bivouac-guest-ed25519")
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		_, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return "", "", err
		}
		defer clear(key)
		block, err := ssh.MarshalPrivateKey(key, "bivouac-guest")
		if err != nil {
			return "", "", errors.New("cannot encode guest SSH key")
		}
		defer clear(block.Bytes)
		data := pem.EncodeToMemory(block)
		defer clear(data)
		if err := publishCloudFile(path, data); err != nil {
			return "", "", err
		}
	}
	data, err := readCloudFile(path, 4096)
	if err != nil {
		return "", "", err
	}
	defer clear(data)
	raw, err := ssh.ParseRawPrivateKey(data)
	key, ok := raw.(*ed25519.PrivateKey)
	if err != nil || !ok {
		return "", "", errors.New("expected a dedicated OpenSSH Ed25519 guest key")
	}
	defer clear(*key)
	derived := ed25519.NewKeyFromSeed(key.Seed())
	defer clear(derived)
	if !key.Equal(derived) {
		return "", "", errors.New("inconsistent guest SSH key")
	}
	public, err := ssh.NewPublicKey(key.Public())
	if err != nil {
		return "", "", errors.New("cannot encode guest SSH public key")
	}
	return path, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(public))), nil
}

func cloudDirectory(parent string) error {
	if err := checkLinuxParent(parent); err != nil || parent == filepath.Dir(parent) {
		return errors.New("choose a private local directory for Linux setup")
	}
	return os.MkdirAll(parent, 0700)
}

// Create with a protected owner-only ACL before writing any private bytes.
func publishCloudFile(path string, data []byte) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sid := user.User.Sid.String()
	sd, err := windows.SecurityDescriptorFromString("O:" + sid + "D:P(A;;FA;;;" + sid + ")")
	if err != nil {
		return err
	}
	sa := windows.SecurityAttributes{Length: uint32(unsafe.Sizeof(windows.SecurityAttributes{})), SecurityDescriptor: sd}
	name := filepath.Join(filepath.Dir(path), ".cloud-"+rand.Text())
	p, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_WRITE|windows.READ_CONTROL, 0, &sa, windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return errors.New("cannot create private Linux setup file")
	}
	f := os.NewFile(uintptr(h), name)
	defer func() { _ = os.Remove(name) }()
	if err = checkCloudACL(h); err == nil {
		_, err = f.Write(data)
	}
	if err == nil {
		err = f.Sync()
	}
	if err := errors.Join(err, f.Close()); err != nil {
		return err
	}
	return moveCloudFile(name, path)
}

// Never replace another install or leave the published file with a second
// link if a scanner holds the temporary name open after publication.
func moveCloudFile(from, to string) error {
	src, err := windows.UTF16PtrFromString(from)
	if err != nil {
		return err
	}
	dst, err := windows.UTF16PtrFromString(to)
	if err != nil {
		return err
	}
	return windows.MoveFileEx(src, dst, 0)
}

func checkCloudACL(h windows.Handle) error {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil || owner == nil || !owner.Equals(user.User.Sid) {
		return errors.New("unexpected Linux setup file owner")
	}
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return errors.New("unprotected Linux setup file")
	}
	acl, _, err := sd.DACL()
	var ace *windows.ACCESS_ALLOWED_ACE
	if err != nil || acl == nil || acl.AceCount != 1 || windows.GetAce(acl, 0, &ace) != nil ||
		ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE ||
		!owner.Equals((*windows.SID)(unsafe.Pointer(&ace.SidStart))) { // #nosec G103 -- GetAce validates the variable-length SID.
		return errors.New("expected an owner-only ACL on Linux setup files")
	}
	return nil
}

func readCloudFile(path string, limit int64) ([]byte, error) {
	f, err := openLinuxZip(path)
	if err != nil {
		return nil, errors.New("cannot open Linux setup file")
	}
	defer func() { _ = f.Close() }()
	h := windows.Handle(f.Fd())
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil || info.NumberOfLinks != 1 ||
		info.FileAttributes&(windows.FILE_ATTRIBUTE_DIRECTORY|windows.FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
		return nil, errors.New("expected a plain, unlinked Linux setup file")
	}
	if err = checkCloudACL(h); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		clear(data)
		return nil, errors.New("cannot read bounded Linux setup file")
	}
	return data, nil
}

const seedNetwork = `version: 2
ethernets:
  eth0:
    dhcp4: true
    dhcp4-overrides:
      use-dns: false
    nameservers:
      addresses: [1.1.1.1, 8.8.8.8]
    dhcp6: false
    accept-ra: false
    link-local: []
`

// CloudSeed publishes the NoCloud inputs as a read-only guest disk.
func CloudSeed(parent string, userData []byte) (string, error) {
	if len(userData) == 0 || len(userData) > 1<<20 {
		return "", errors.New("expected 1 byte to 1 MiB of cloud-init user-data")
	}
	if err := cloudDirectory(parent); err != nil {
		return "", err
	}
	id := sha256.Sum256(append([]byte(seedNetwork), userData...))
	path := filepath.Join(parent, fmt.Sprintf("cidata-%x.img", id[:16]))
	image := seedImage(id, userData)
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if err := publishCloudFile(path, image); err != nil {
			return "", err
		}
	}
	data, err := readCloudFile(path, int64(len(image)))
	if err != nil || !bytes.Equal(data, image) {
		return "", errors.New("cloud-init seed is inaccessible or differs from requested inputs")
	}
	return path, nil
}

// A 4 MiB FAT16 volume with 512-byte clusters, two 32-sector FATs and
// 64 root entries. The fixed inputs fit contiguously after sector 68.
func seedImage(id [32]byte, userData []byte) []byte {
	const sector = 512
	image := make([]byte, 8192*sector)
	le := binary.LittleEndian
	copy(image, "\xeb\x3c\x90MSDOS5.0")
	le.PutUint16(image[11:], sector)
	image[13], image[14], image[16], image[17] = 1, 1, 2, 64
	le.PutUint16(image[19:], 8192)
	image[21], image[22], image[24], image[26] = 0xf8, 32, 32, 16
	image[36], image[38] = 0x80, 0x29
	copy(image[39:], id[:4])
	copy(image[43:], "CIDATA     FAT16   ")
	image[510], image[511] = 0x55, 0xaa
	fat := image[sector : 33*sector]
	copy(fat, "\xf8\xff\xff\xff")
	dir := image[65*sector : 69*sector]
	copy(dir, "CIDATA     ")
	dir[11] = 8
	dir = dir[32:]
	cluster := uint16(2)
	add := func(name, alias string, data []byte) {
		dir = seedLongName(dir, name, alias)
		copy(dir, alias)
		dir[11], dir[24] = 0x20, 0x21
		le.PutUint16(dir[26:], cluster)
		le.PutUint32(dir[28:], uint32(len(data))) // #nosec G115 -- user-data bounded at 1 MiB, other inputs fixed.
		dir = dir[32:]
		copy(image[(69+int(cluster)-2)*sector:], data)
		for offset := 0; offset < len(data); offset += sector {
			next := cluster + 1
			if offset+sector >= len(data) {
				next = 0xffff
			}
			le.PutUint16(fat[2*cluster:], next)
			cluster++
		}
	}
	add("meta-data", "META-D~1   ", fmt.Appendf(nil, "instance-id: bivouac-%x\n", id[:16]))
	add("network-config", "NETWOR~1   ", []byte(seedNetwork))
	add("user-data", "USER-D~1   ", userData)
	copy(image[33*sector:], fat)
	return image
}

// VFAT stores 13 UTF-16 code units per entry in reverse entry order.
// The three NoCloud filenames are fixed ASCII.
func seedLongName(dir []byte, name, alias string) []byte {
	var sum byte
	for i := range len(alias) {
		sum = (sum>>1 | sum<<7) + alias[i]
	}
	for index := len(name) / 13; index >= 0; index-- {
		dir[0], dir[11], dir[13] = byte(index+1), 0x0f, sum // #nosec G115 -- at most two entries.
		if index == len(name)/13 {
			dir[0] |= 0x40
		}
		for i, offset := range [...]int{1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30} {
			n := index*13 + i
			switch {
			case n < len(name):
				dir[offset] = name[n]
			case n > len(name):
				dir[offset], dir[offset+1] = 0xff, 0xff
			}
		}
		dir = dir[32:]
	}
	return dir
}
