package linuxguest

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCloudAccount(t *testing.T) {
	data := []byte("root:x:0:0::/root:/bin/bash\n" + CloudUser + ":x:1000:1000::/home/" + CloudUser + ":/bin/bash\n")
	accounts, err := provisionAccounts(data)
	if err != nil || accounts[CloudUser].uid != 1000 {
		t.Fatal("factory account rejected", err)
	}
}

func TestCloudCDI(t *testing.T) {
	const icd = "/usr/share/vulkan/icd.d/gfxstream_icd.x86_64.json"
	const deps = "libdrm.so.2 => /lib/x86_64-linux-gnu/libdrm.so.2 (0x00)\nlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00)\n"
	b, err := cloudCDI(icd, []byte(deps))
	if err != nil || !json.Valid(b) {
		t.Fatal(err)
	}
	for _, value := range []string{cloudDriver, icd, containerICD, "/dev/dri/renderD128", "/opt/bivouac-gpu/lib/libdrm.so.2", "ci.local/gpu"} {
		if !strings.Contains(string(b), value) {
			t.Error("missing", value)
		}
	}
	if strings.Contains(string(b), "libc.so") {
		t.Fatal("replaced libc")
	}
	for _, bad := range []string{"libfoo.so => not found", "libfoo.so => /tmp/libfoo.so", "libfoo.so => /lib/x86_64-linux-gnu/../libfoo.so"} {
		if _, err := cloudCDI(icd, []byte(deps+bad)); err == nil {
			t.Fatal("accepted invalid library")
		}
	}
}

func TestCloudResult(t *testing.T) {
	if CloudResult([]byte("ready")) != nil {
		t.Fatal("refused ready")
	}
	for _, value := range []string{"boot", "packages", "graphics", "services", "runner", "untrusted-output", ""} {
		if err := CloudResult([]byte(value)); err == nil || strings.Contains(err.Error(), "untrusted-output") {
			t.Fatal("accepted invalid result or leaked output")
		}
	}
}
