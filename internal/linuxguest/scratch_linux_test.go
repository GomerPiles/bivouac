package linuxguest

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// scratchGuest stands in for sudo and systemctl: tee rewrites existing sysfs
// attributes and mount appends to a fake mount table.
type scratchGuest struct {
	sysfsTee
	mountinfo  string
	skipBind   string
	inactive   bool
	refuseStep string
}

func (g *scratchGuest) Output(_ context.Context, binary string, args []string) ([]byte, error) {
	g.calls = append(g.calls, append([]string{binary}, args...))
	if binary == "/usr/bin/systemctl" {
		if g.inactive {
			return nil, errors.New("inactive")
		}
		return nil, nil
	}
	if binary != "/usr/bin/sudo" || len(args) < 2 || args[0] != "-n" || args[1] == g.refuseStep {
		return nil, errors.New("refused")
	}
	if args[1] != "/usr/bin/mount" {
		return nil, nil
	}
	root, point := "/", args[len(args)-1]
	if args[2] == "--bind" {
		root = strings.TrimPrefix(args[3], scratchMount)
		if point == g.skipBind {
			return nil, nil
		}
	}
	f, err := os.OpenFile(g.mountinfo, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		return nil, err
	}
	_, err = fmt.Fprintf(f, "90 1 254:16 %s %s rw,relatime - ext4 /dev/vdb rw\n", root, point)
	return nil, errors.Join(err, f.Close())
}

func fakeScratch(t *testing.T, sectors int) (sysfs string, g *scratchGuest) {
	t.Helper()
	sysfs = t.TempDir()
	vdb := filepath.Join(sysfs, "block", "vdb")
	for dir, files := range map[string]map[string]string{
		filepath.Join(vdb, "device"): {"vendor": "0x1af4\n", "device": "0x0002\n"},
		vdb:                          {"size": strconv.Itoa(sectors) + "\n", "dev": "254:16\n"},
		filepath.Join(vdb, "queue"):  {"scheduler": "[none] mq-deadline\n", "max_sectors_kb": "1280\n", "write_cache": "write back\n"},
	} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, value := range files {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(value), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	mountinfo := filepath.Join(t.TempDir(), "mountinfo")
	if err := os.WriteFile(mountinfo, []byte("29 1 254:2 / / rw,relatime shared:1 - ext4 /dev/vda2 rw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return sysfs, &scratchGuest{mountinfo: mountinfo}
}

func TestMountCrosvmScratch(t *testing.T) {
	sysfs, g := fakeScratch(t, CrosvmScratchBytes/512)
	if err := mountCrosvmScratch(context.Background(), sysfs, g.mountinfo, "/opt/actions-runner", g); err != nil {
		t.Fatal(err)
	}
	queue := filepath.Join(sysfs, "block", "vdb", "queue")
	for name, want := range map[string]string{"scheduler": "mq-deadline", "max_sectors_kb": "128", "write_cache": "write through"} {
		if data, err := os.ReadFile(filepath.Join(queue, name)); err != nil || string(data) != want {
			t.Fatalf("%s = %q, %v", name, data, err)
		}
	}
	var steps []string
	for _, call := range g.calls {
		steps = append(steps, strings.Join(call, " "))
	}
	user := strconv.Itoa(os.Getuid()) + " -g " + strconv.Itoa(os.Getgid())
	want := []string{
		"/usr/bin/sudo -n /usr/sbin/mkfs.ext4 -q -F -m 0 -O ^has_journal -E lazy_itable_init=1,nodiscard /dev/vdb",
		"/usr/bin/sudo -n /usr/bin/mkdir -m 0755 /run/bivouac-scratch",
		"/usr/bin/sudo -n /usr/bin/mount -t ext4 -o relatime,noinit_itable /dev/vdb /run/bivouac-scratch",
		"/usr/bin/sudo -n /usr/bin/install -d -o " + user + " -m 0755 /opt/actions-runner/_work",
		"/usr/bin/sudo -n /usr/bin/install -d -o " + user + " -m 0755 /run/bivouac-scratch/work",
		"/usr/bin/sudo -n /usr/bin/install -d -o 0 -g 0 -m 0710 /var/lib/docker",
		"/usr/bin/sudo -n /usr/bin/install -d -o 0 -g 0 -m 0710 /run/bivouac-scratch/docker",
		"/usr/bin/sudo -n /usr/bin/install -d -o 0 -g 0 -m 0700 /var/lib/containerd",
		"/usr/bin/sudo -n /usr/bin/install -d -o 0 -g 0 -m 0700 /run/bivouac-scratch/containerd",
		"/usr/bin/sudo -n /usr/bin/systemctl stop docker.socket docker.service containerd.service",
		"/usr/bin/sudo -n /usr/bin/mount --bind /run/bivouac-scratch/work /opt/actions-runner/_work",
		"/usr/bin/sudo -n /usr/bin/mount --bind /run/bivouac-scratch/docker /var/lib/docker",
		"/usr/bin/sudo -n /usr/bin/mount --bind /run/bivouac-scratch/containerd /var/lib/containerd",
		"/usr/bin/sudo -n /usr/bin/systemctl start containerd.service docker.service",
		"/usr/bin/systemctl is-active --quiet containerd.service docker.service",
	}
	if got := steps[3:]; !slices.Equal(got, want) {
		t.Fatalf("steps:\n%s", strings.Join(got, "\n"))
	}
	// A second preparation in the same boot accepts the proven layout as is.
	g.calls = nil
	if err := mountCrosvmScratch(context.Background(), sysfs, g.mountinfo, "/opt/actions-runner", g); err != nil {
		t.Fatal(err)
	}
	if len(g.calls) != 4 || g.calls[3][0] != "/usr/bin/systemctl" {
		t.Fatal("same-boot preparation changed the scratch disk", g.calls)
	}
}

func TestMountCrosvmScratchRefusals(t *testing.T) {
	for _, kind := range []string{"size", "mounted", "virtio", "refused", "bind", "noatime", "service"} {
		t.Run(kind, func(t *testing.T) {
			sectors := CrosvmScratchBytes / 512
			if kind == "size" {
				sectors--
			}
			sysfs, g := fakeScratch(t, sectors)
			switch kind {
			case "mounted":
				if err := os.WriteFile(g.mountinfo, []byte("30 1 254:16 / /mnt rw - ext4 /dev/vdb rw\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "virtio":
				if err := os.WriteFile(filepath.Join(sysfs, "block", "vdb", "device", "device"), []byte("0x0001\n"), 0o600); err != nil {
					t.Fatal(err)
				}
			case "refused":
				g.refuseStep = "/usr/sbin/mkfs.ext4"
			case "bind":
				g.skipBind = "/var/lib/docker"
			case "noatime":
				// A same-boot layout complete but for one noatime bind.
				layout := "90 1 254:16 / /run/bivouac-scratch rw,relatime - ext4 /dev/vdb rw\n" +
					"91 1 254:16 /work /opt/actions-runner/_work rw,noatime - ext4 /dev/vdb rw\n" +
					"92 1 254:16 /docker /var/lib/docker rw,relatime - ext4 /dev/vdb rw\n" +
					"93 1 254:16 /containerd /var/lib/containerd rw,relatime - ext4 /dev/vdb rw\n"
				if err := os.WriteFile(g.mountinfo, []byte(layout), 0o600); err != nil {
					t.Fatal(err)
				}
			case "service":
				g.inactive = true
			}
			if err := mountCrosvmScratch(context.Background(), sysfs, g.mountinfo, "/opt/actions-runner", g); err == nil {
				t.Fatal("unproven scratch disk accepted")
			}
			for _, call := range g.calls {
				if (kind == "size" || kind == "virtio") || (kind == "mounted" || kind == "noatime") && slices.Contains(call, "/usr/sbin/mkfs.ext4") {
					t.Fatal("refused disk was modified", g.calls)
				}
			}
		})
	}
}

func TestReadMounts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "mountinfo")
	data := "36 35 98:0 /mnt\\040one /a\\134b rw,noatime master:1 shared:2 - ext3 /dev/root rw\n37 35 98:0 / /c rw,relatime - tmpfs tmpfs rw\n"
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	mounts, err := readMounts(path)
	if err != nil || len(mounts) != 2 || mounts[0] != (mountEntry{dev: "98:0", root: "/mnt one", point: `/a\b`, fstype: "ext3"}) || mounts[1].fstype != "tmpfs" || !mounts[1].relatime {
		t.Fatal(mounts, err)
	}
	if err := os.WriteFile(path, []byte("36 35 98:0 / /a rw ext3 /dev/root rw\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readMounts(path); err == nil {
		t.Fatal("mount entry without separator accepted")
	}
}
