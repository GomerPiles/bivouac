package linuxguest

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"time"
)

// Every SSH command logs in, and sshd's syslog(3) blocks once journald stops
// draining /dev/log. A persistent journal stalls whenever the guest disk does,
// so status probes timed out during heavy guest I/O. The disposable guest
// keeps its journal in /run for the rest of the boot. The runtime journal
// exists only after the move; its directory is closed to the guest user, so
// the read-back also runs through sudo.
func volatileJournal(ctx context.Context, root string, commands guestCommands) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	id, err := readBounded(filepath.Join(root, "etc", "machine-id"), sysfsReadBound)
	machine := strings.TrimSpace(string(id))
	if err != nil || len(machine) != 32 || strings.Trim(machine, "0123456789abcdef") != "" {
		return errors.New("guest machine identity is unavailable")
	}
	if _, err := commands.Output(ctx, "/usr/bin/sudo", []string{"-n", "/usr/bin/journalctl", "--relinquish-var"}); err != nil {
		return errors.New("guest journal could not move to memory")
	}
	runtime := filepath.Join(root, "run", "log", "journal", machine, "system.journal")
	if _, err := commands.Output(ctx, "/usr/bin/sudo", []string{"-n", "/usr/bin/test", "-s", runtime}); err != nil {
		return errors.New("guest journal did not move to memory")
	}
	return nil
}
