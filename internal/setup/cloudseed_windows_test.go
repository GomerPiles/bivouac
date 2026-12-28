package setup

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestCloudPublicationNeverReplaces(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "input")
	if err := publishCloudFile(path, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if err := publishCloudFile(path, []byte("second")); err == nil {
		t.Fatal("replaced an existing file")
	}
	if data, err := readCloudFile(path, 10); err != nil || string(data) != "first" {
		t.Fatal("wrong file content or permissions", err)
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 {
		t.Fatal("leftover staging files")
	}
}

func TestCloudKey(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "inputs")
	path, authorized, err := CloudKey(parent)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(authorized))
	if err != nil || pub.Type() != ssh.KeyAlgoED25519 || len(rest) != 0 || strings.ContainsAny(authorized, "\r\n") {
		t.Fatal("invalid guest authorized key")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(data)
	signer, err := ssh.ParsePrivateKey(data)
	if err != nil || !bytes.Equal(pub.Marshal(), signer.PublicKey().Marshal()) {
		t.Fatal("guest identity differs")
	}
	if next, key, err := CloudKey(parent); err != nil || next != path || key != authorized {
		t.Fatal("did not reuse the guest identity")
	}
	if _, key, err := CloudKey(t.TempDir()); err != nil || key == authorized {
		t.Fatal("guest identity shared across homes")
	}
	if err := os.Link(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CloudKey(parent); err == nil {
		t.Fatal("accepted a linked guest identity")
	}
}

func TestCloudKeyRejectsInheritedACL(t *testing.T) {
	parent := t.TempDir()
	path := filepath.Join(parent, "bivouac-guest-ed25519")
	if err := os.WriteFile(path, []byte("placeholder"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := CloudKey(parent); err == nil || strings.Contains(err.Error(), "Ed25519") {
		t.Fatal("did not check ACL before reading the file")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "placeholder" {
		t.Fatal("overwrote an unowned file")
	}
}

func TestCloudSeed(t *testing.T) {
	parent := t.TempDir()
	userData := bytes.Repeat([]byte("#cloud-config\n"), 100)
	path, err := CloudSeed(parent, userData)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := CloudSeed(parent, userData); err != nil || again != path {
		t.Fatal("seed not reusable")
	}
	if other, err := CloudSeed(parent, []byte("#cloud-config\n")); err != nil || other == path {
		t.Fatal("seed ID ignores user-data")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 4<<20 || string(data[43:54]) != "CIDATA     " || binary.LittleEndian.Uint16(data[510:]) != 0xaa55 {
		t.Fatal("invalid FAT16 boot sector")
	}
	fat := data[512 : 33*512]
	if !bytes.Equal(fat, data[33*512:65*512]) {
		t.Fatal("different FAT copies")
	}
	entries := data[65*512 : 69*512]
	if string(entries[:11]) != "CIDATA     " || entries[11] != 8 {
		t.Fatal("missing volume label")
	}
	for entry, want := range map[int][]byte{2: []byte("instance-id: bivouac-"), 5: []byte(seedNetwork), 7: userData} {
		e := entries[entry*32:]
		size := int(binary.LittleEndian.Uint32(e[28:]))
		cluster := binary.LittleEndian.Uint16(e[26:])
		var content []byte
		for cluster != 0xffff {
			if cluster < 2 || len(content) >= size {
				t.Fatal("invalid cluster chain")
			}
			offset := (69 + int(cluster) - 2) * 512
			content = append(content, data[offset:offset+512]...)
			cluster = binary.LittleEndian.Uint16(fat[cluster*2:])
		}
		if len(content) < size || !bytes.HasPrefix(content[:size], want) || entry != 2 && size != len(want) {
			t.Fatal("incorrect FAT16 contents")
		}
	}
	if err := os.WriteFile(path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := CloudSeed(parent, userData); err == nil {
		t.Fatal("reused a modified seed")
	}
}

func TestCloudSeedLimit(t *testing.T) {
	for _, data := range [][]byte{nil, make([]byte, 1<<20+1)} {
		parent := filepath.Join(t.TempDir(), "inputs")
		if _, err := CloudSeed(parent, data); err == nil {
			t.Fatal("invalid size accepted")
		}
		if _, err := os.Stat(parent); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("invalid seed created files")
		}
	}
}
