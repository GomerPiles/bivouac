//go:build linux

package linuxguest

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/unix"
)

// setClock steps CLOCK_REALTIME to the host time on the kernel command line
// plus the time since the kernel started. Guest time lags the host's by the
// short interval between the helper reading the host clock and kernel start;
// NTP, where reachable, refines it later. EFI boots carry no word: no change.
func setClock() error {
	if os.Getuid() != 0 {
		return errors.New("guest clock requires root")
	}
	cmdline, err := readBounded("/proc/cmdline", 4096)
	if err != nil {
		return err
	}
	host, ok, err := hostClock(string(cmdline))
	if err != nil || !ok {
		return err
	}
	var boot unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &boot); err != nil {
		return err
	}
	now := unix.NsecToTimespec(host.Add(time.Duration(boot.Nano())).UnixNano())
	return unix.ClockSettime(unix.CLOCK_REALTIME, &now)
}
