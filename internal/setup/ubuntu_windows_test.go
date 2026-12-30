package setup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/GomerPiles/bivouac/internal/pins"
)

func TestUbuntuImage(t *testing.T) {
	src := UbuntuImage()
	base := pins.Current().UbuntuNobleAMD64.BaseURL()
	if src.Disk != base+"ubuntu-24.04-server-cloudimg-amd64.img" ||
		src.Kernel != base+"unpacked/ubuntu-24.04-server-cloudimg-amd64-vmlinuz-generic" ||
		src.Initrd != base+"unpacked/ubuntu-24.04-server-cloudimg-amd64-initrd-generic" {
		t.Fatal("expected matching dated Ubuntu Server cloud assets")
	}
	for _, pin := range []string{src.DiskSHA256, src.KernelSHA256, src.InitrdSHA256} {
		if len(pin) != 64 || strings.Trim(pin, "0123456789abcdef") != "" {
			t.Fatal("missing pinned SHA-256")
		}
	}
}

func cloudFixture(t *testing.T) (CloudImage, string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, data []byte) (string, string) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		return p, fmt.Sprintf("%x", sha256.Sum256(data))
	}
	var src CloudImage
	var h [104]byte
	copy(h[:], "QFI\xfb")
	binary.BigEndian.PutUint32(h[4:], 3)
	binary.BigEndian.PutUint64(h[24:], 4096)
	src.Disk, src.DiskSHA256 = write("image.img", h[:])
	src.Kernel, src.KernelSHA256 = write("kernel", []byte("kernel"))
	src.Initrd, src.InitrdSHA256 = write("initrd", []byte("initrd"))
	tool, _ := write("qemu-img.exe", nil)
	return src, tool
}

func TestCloudImageLocalStageAndReuse(t *testing.T) {
	src, tool := cloudFixture(t)
	parent := filepath.Join(t.TempDir(), "staged")
	conversions := 0
	convert := func(_ context.Context, qemuImg, file, dst string) error {
		conversions++
		if qemuImg != tool || file == src.Disk || filepath.Dir(file) != parent {
			t.Fatal("expected cached QCOW2 and selected tool")
		}
		if info, err := os.Stat(dst); err != nil || info.Size() != 4096 {
			t.Fatal("wrong initial virtual size")
		}
		f, err := os.OpenFile(dst, os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write([]byte("raw"))
		return errors.Join(err, f.Close())
	}
	got, err := stageCloud(t.Context(), parent, tool, src, 8192, convert)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(got.Disk)
	if err != nil || len(data) != 8192 || string(data[:3]) != "raw" ||
		got.DiskSHA256 != fmt.Sprintf("%x", sha256.Sum256(data)) || got.DiskSHA256 == src.DiskSHA256 {
		t.Fatal("wrong staged raw disk or checksum")
	}
	if got.KernelSHA256 != src.KernelSHA256 || got.InitrdSHA256 != src.InitrdSHA256 ||
		filepath.Dir(got.Kernel) != parent || filepath.Dir(got.Initrd) != parent {
		t.Fatal("boot artifacts differ from verified inputs")
	}
	if err := os.Remove(src.Kernel); err != nil {
		t.Fatal(err)
	}
	if again, err := stageCloud(t.Context(), parent, tool, src, 8192, convert); err != nil || again != got || conversions != 1 {
		t.Fatalf("verified cache not reused: %v", err)
	}
	if larger, err := stageCloud(t.Context(), parent, tool, src, 16384, convert); err != nil || larger.Disk == got.Disk || conversions != 2 {
		t.Fatalf("conversion did not honor expansion size: %v", err)
	}
	data[0]++
	if err := os.WriteFile(got.Disk, data, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := stageCloud(t.Context(), parent, tool, src, 8192, convert); err == nil || conversions != 2 {
		t.Fatal("accepted a modified raw disk or reran conversion")
	}
	if err := os.Remove(got.Disk); err != nil {
		t.Fatal(err)
	}
	if rebuilt, err := stageCloud(t.Context(), parent, tool, src, 8192, convert); err != nil || rebuilt != got || conversions != 3 {
		t.Fatal("did not restore missing raw disk", err)
	}
	if err := os.WriteFile(got.Kernel, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := stageCloud(t.Context(), parent, tool, src, 8192, convert); err == nil {
		t.Fatal("accepted modified cache")
	}
}

func TestCloudStreamUnknownSize(t *testing.T) {
	pin := fmt.Sprintf("%x", sha256.Sum256([]byte("abc")))
	for _, tc := range []string{"abc", "abcde"} {
		var dst bytes.Buffer
		err := verifyCloudStream(t.Context(), &dst, strings.NewReader(tc), -1, 3, pin)
		if (err == nil) != (tc == "abc") || dst.String() != "abc" {
			t.Errorf("wrong limit for %q, wrote %q, error %v", tc, dst.String(), err)
		}
	}
}

func TestCloudImageRejectsUnsafeDisk(t *testing.T) {
	for _, offset := range []int{0, 7, 8, 16, 24, 32, 79} {
		src, tool := cloudFixture(t)
		b, err := os.ReadFile(src.Disk)
		if err != nil {
			t.Fatal(err)
		}
		b[offset] = 4
		if err := os.WriteFile(src.Disk, b, 0600); err != nil {
			t.Fatal(err)
		}
		src.DiskSHA256 = fmt.Sprintf("%x", sha256.Sum256(b))
		if _, err := stageCloud(t.Context(), t.TempDir(), tool, src, 8192, func(context.Context, string, string, string) error {
			t.Fatal("invoked qemu-img with an unsafe QCOW2 header")
			return nil
		}); err == nil {
			t.Fatalf("accepted modified header at byte %d", offset)
		}
	}
}

func TestCloudImageRejectsInvalidInputs(t *testing.T) {
	src, tool := cloudFixture(t)
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := StageCloudImage(ctx, dir, tool, src); !errors.Is(err, context.Canceled) {
		t.Fatal("ignored cancellation")
	}
	src.KernelSHA256 = strings.Repeat("0", 64)
	if _, err := StageCloudImage(t.Context(), dir, tool, src); err == nil {
		t.Fatal("accepted changed kernel")
	}
	for _, file := range []string{"relative.img", "http://example.invalid", "https://example.invalid/file?arg=1"} {
		if _, _, err := cloudSource(t.Context(), file); err == nil || strings.Contains(err.Error(), file) {
			t.Fatal("accepted or echoed unsafe source")
		}
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("failed verification left unverified assets")
	}
}
