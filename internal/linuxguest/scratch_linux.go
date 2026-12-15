//go:build linux

package linuxguest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The Crosvm guest's raw scratch disk (vdb) holds job work and container
// storage, so heavy job I/O bypasses the root disk's QCOW overlay. The disk is
// disposable: ext4 without a journal, no discard, and a guest write cache in
// write-through mode, so the guest never sends flushes. It starts empty on
// each boot, so baseline container images would be hidden.
const scratchMount = "/run/bivouac-scratch"

type scratchBind struct {
	sub, target, mode string
	runner            bool
}

// scratchBinds keeps the baseline's owners and modes for the hidden paths.
func scratchBinds(runnerDir string) []scratchBind {
	return []scratchBind{
		{sub: "work", target: filepath.Join(runnerDir, "_work"), mode: "0755", runner: true},
		{sub: "docker", target: "/var/lib/docker", mode: "0710"},
		{sub: "containerd", target: "/var/lib/containerd", mode: "0700"},
	}
}

// mountCrosvmScratch formats vdb and mounts it over job work and container
// storage before the runner starts. Docker and containerd are stopped around
// the bind mounts. Preparation runs unprivileged, so each step is sudo with a
// fixed argv; the mount table and service states are read back afterwards.
func mountCrosvmScratch(ctx context.Context, sysfs, mountinfo, runnerDir string, commands guestCommands) error {
	device := filepath.Join(sysfs, "block", "vdb")
	if err := virtioBlock(device); err != nil {
		return err
	}
	size, err := readBounded(filepath.Join(device, "size"), sysfsReadBound)
	if err != nil || strings.TrimSpace(string(size)) != strconv.Itoa(CrosvmScratchBytes/512) {
		return errors.New("crosvm scratch disk size differs")
	}
	number, err := readBounded(filepath.Join(device, "dev"), sysfsReadBound)
	if err != nil {
		return errors.New("crosvm scratch disk number is unavailable")
	}
	dev := strings.TrimSpace(string(number))
	mounts, err := readMounts(mountinfo)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	binds := scratchBinds(runnerDir)
	if err := tuneQueue(ctx, device, [][2]string{{"scheduler", crosvmScheduler}, {"max_sectors_kb", crosvmMaxSectorsKB}, {"write_cache", "write through"}}, commands); err != nil {
		return err
	}
	for _, m := range mounts {
		// The factory's same-boot trial prepares again after sanitation; only
		// the complete layout from this boot's first preparation is accepted.
		if m.dev == dev {
			return scratchMounted(ctx, mountinfo, dev, binds, commands)
		}
	}
	uid, gid := strconv.Itoa(os.Getuid()), strconv.Itoa(os.Getgid())
	steps := [][]string{
		// The new sparse file reads as zeros, so the lazily initialized inode
		// tables need no background zeroing (noinit_itable).
		{"/usr/sbin/mkfs.ext4", "-q", "-F", "-m", "0", "-O", "^has_journal", "-E", "lazy_itable_init=1,nodiscard", "/dev/vdb"},
		{"/usr/bin/mkdir", "-m", "0755", scratchMount},
		// Job caches may prune by access time, so reads must update it.
		{"/usr/bin/mount", "-t", "ext4", "-o", "relatime,noinit_itable", "/dev/vdb", scratchMount},
	}
	for _, b := range binds {
		owner := []string{"-o", "0", "-g", "0"}
		if b.runner {
			owner = []string{"-o", uid, "-g", gid}
		}
		for _, path := range []string{b.target, filepath.Join(scratchMount, b.sub)} {
			steps = append(steps, slices.Concat([]string{"/usr/bin/install", "-d"}, owner, []string{"-m", b.mode, path}))
		}
	}
	steps = append(steps, []string{"/usr/bin/systemctl", "stop", "docker.socket", "docker.service", "containerd.service"})
	for _, b := range binds {
		steps = append(steps, []string{"/usr/bin/mount", "--bind", filepath.Join(scratchMount, b.sub), b.target})
	}
	steps = append(steps, []string{"/usr/bin/systemctl", "start", "containerd.service", "docker.service"})
	for _, step := range steps {
		if _, err := commands.Output(ctx, "/usr/bin/sudo", append([]string{"-n"}, step...)); err != nil {
			return errors.New("crosvm scratch disk preparation was refused")
		}
	}
	return scratchMounted(ctx, mountinfo, dev, binds, commands)
}

// scratchMounted proves the scratch file system and each bind are the
// visible relatime mounts at their targets and that container services run
// again.
func scratchMounted(ctx context.Context, mountinfo, dev string, binds []scratchBind, commands guestCommands) error {
	mounts, err := readMounts(mountinfo)
	if err != nil {
		return err
	}
	want := map[string]string{scratchMount: "/"}
	for _, b := range binds {
		want[b.target] = "/" + b.sub
	}
	for point, root := range want {
		// The last mount at a point is the visible one.
		var top *mountEntry
		for i := range mounts {
			if mounts[i].point == point {
				top = &mounts[i]
			}
		}
		if top == nil || top.dev != dev || top.root != root || top.fstype != "ext4" || !top.relatime {
			return errors.New("crosvm scratch disk is not mounted as required")
		}
	}
	if _, err := commands.Output(ctx, "/usr/bin/systemctl", []string{"is-active", "--quiet", "containerd.service", "docker.service"}); err != nil {
		return errors.New("container services did not restart on the scratch disk")
	}
	return nil
}

type mountEntry struct {
	dev, root, point, fstype string
	relatime                 bool
}

// readMounts parses /proc/self/mountinfo (proc(5)): ID, parent, major:minor,
// root, mount point, options, optional fields, "-", type, source, options.
func readMounts(path string) ([]mountEntry, error) {
	data, err := readBounded(path, 1<<20)
	if err != nil {
		return nil, errors.New("guest mount table is unavailable")
	}
	var mounts []mountEntry
	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		separator := -1
		for i := 6; i < len(fields); i++ {
			if fields[i] == "-" {
				separator = i
				break
			}
		}
		if separator < 0 || separator+1 >= len(fields) {
			return nil, errors.New("invalid guest mount table")
		}
		mounts = append(mounts, mountEntry{
			dev: fields[2], root: unescapeMount(fields[3]), point: unescapeMount(fields[4]), fstype: fields[separator+1],
			relatime: slices.Contains(strings.Split(fields[5], ","), "relatime"),
		})
	}
	return mounts, nil
}

// unescapeMount decodes the octal escapes mountinfo uses for space, tab,
// newline and backslash.
func unescapeMount(field string) string {
	return strings.NewReplacer(`\040`, " ", `\011`, "\t", `\012`, "\n", `\134`, `\`).Replace(field)
}
