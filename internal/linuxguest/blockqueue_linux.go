package linuxguest

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// Crosvm on Windows serves its QCOW overlay from one host thread under one
// file lock and advertises single-segment requests without a size limit, so a
// guest read can wait behind megabytes of queued writes. The launch command
// line limits the disk to one eight-entry hardware queue; here the root disk
// gets mq-deadline, which dispatches reads ahead of queued writes, and 128 KiB
// requests, which bound each host lock hold. Values are fixed and read back:
// a kernel that ignores them fails preparation instead of silently stalling.
const (
	crosvmScheduler     = "mq-deadline"
	crosvmMaxSectorsKB  = "128"
	virtioVendor        = "0x1af4"
	virtioBlockDeviceID = "0x0002"
	sysfsReadBound      = 256
)

// tuneCrosvmBlockQueue applies the fixed root-disk queue settings below sysfs
// (normally "/sys") after checking that vda is the virtio block root disk.
func tuneCrosvmBlockQueue(ctx context.Context, sysfs string, commands guestCommands) error {
	device := filepath.Join(sysfs, "block", "vda")
	if err := virtioBlock(device); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return tuneQueue(ctx, device, [][2]string{{"scheduler", crosvmScheduler}, {"max_sectors_kb", crosvmMaxSectorsKB}}, commands)
}

// virtioBlock checks that a sysfs block device is a virtio block disk.
func virtioBlock(device string) error {
	vendor, err := readBounded(filepath.Join(device, "device", "vendor"), sysfsReadBound)
	if err != nil || strings.TrimSpace(string(vendor)) != virtioVendor {
		return errors.New("crosvm disk is not a virtio device")
	}
	id, err := readBounded(filepath.Join(device, "device", "device"), sysfsReadBound)
	if err != nil || strings.TrimSpace(string(id)) != virtioBlockDeviceID {
		return errors.New("crosvm disk is not a virtio block device")
	}
	return nil
}

// tuneQueue writes existing queue attributes and reads each back.
// Preparation runs unprivileged, so writes use sudo with fixed argv; tee
// cannot create sysfs attributes, and the read-back proves the write.
func tuneQueue(ctx context.Context, device string, settings [][2]string, commands guestCommands) error {
	queue := filepath.Join(device, "queue")
	for _, setting := range settings {
		path := filepath.Join(queue, setting[0])
		if _, err := readBounded(path, sysfsReadBound); err != nil {
			return errors.New("crosvm disk queue setting is unavailable")
		}
		if _, err := commands.Input(ctx, "/usr/bin/sudo", []string{"-n", "/usr/bin/tee", path}, []byte(setting[1])); err != nil {
			return errors.New("crosvm disk queue setting was refused")
		}
		data, err := readBounded(path, sysfsReadBound)
		if err != nil || !queueValueSet(string(data), setting[1]) {
			return errors.New("crosvm disk queue setting did not apply")
		}
	}
	return nil
}

// queueValueSet accepts a plain value ("write through" included) or the
// bracketed active entry sysfs shows for the scheduler ("none [mq-deadline]").
func queueValueSet(data, want string) bool {
	return strings.TrimSpace(data) == want || slices.Contains(strings.Fields(data), "["+want+"]")
}
