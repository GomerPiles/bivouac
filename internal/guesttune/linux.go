package guesttune

import (
	"fmt"
	"regexp"
	"strings"
)

// Linux is the Ubuntu CI profile. Units come from the Ubuntu 24.04 ARM64
// cloud image; masking a unit an image lacks only records the mask.
func Linux() Profile {
	return Profile{OS: "linux", Groups: linuxGroups(), parse: parseUnit}
}

func linuxGroups() []Group {
	return []Group{
		{
			Name:     "updates",
			Summary:  "daily apt list refreshes and unattended upgrades (apt-get still works)",
			Services: system("apt-daily.timer", "apt-daily-upgrade.timer", "apt-daily.service", "apt-daily-upgrade.service", "unattended-upgrades.service"),
		},
		{
			Name:     "snap",
			Summary:  "snapd, its seeding and snap refreshes",
			Services: system("snapd.service", "snapd.socket", "snapd.seeded.service", "snapd.apparmor.service", "snapd.autoimport.service", "snapd.core-fixup.service", "snapd.recovery-chooser-trigger.service", "snapd.system-shutdown.service", "snapd.snap-repair.timer", "lxd-installer.socket"),
		},
		{
			Name:     "telemetry",
			Summary:  "MOTD news, Ubuntu Pro/ESM checks, update notifications and crash upload",
			Services: system("motd-news.timer", "motd-news.service", "ua-timer.timer", "ua-timer.service", "esm-cache.service", "ubuntu-advantage.service", "update-notifier-download.timer", "update-notifier-motd.timer", "apport.service", "apport-autoreport.path", "apport-autoreport.timer", "apport-forward.socket", "pollinate.service"),
		},
		{
			Name:     "indexing",
			Summary:  "man page and locate database rebuilds",
			Services: system("man-db.timer", "man-db.service", "plocate-updatedb.timer", "plocate-updatedb.service"),
		},
		{
			Name:     "firmware",
			Summary:  "firmware update metadata refreshes",
			Services: system("fwupd-refresh.timer", "fwupd-refresh.service", "fwupd.service"),
		},
		{
			Name:     "maintenance",
			Summary:  "periodic filesystem scrub and trim, package database backups and sysstat accounting",
			Services: system("e2scrub_all.timer", "e2scrub_all.service", "e2scrub_reap.service", "fstrim.timer", "fstrim.service", "dpkg-db-backup.timer", "dpkg-db-backup.service", "sysstat.service", "sysstat-collect.timer", "sysstat-summary.timer"),
		},
		{
			Name:     "hardware",
			Summary:  "daemons for hardware a VZ guest lacks: multipath, iSCSI, LVM and RAID monitoring, modems, removable disks and VMware tools",
			Services: system("multipathd.service", "multipathd.socket", "iscsid.socket", "open-iscsi.service", "lvm2-monitor.service", "mdcheck_start.timer", "mdcheck_continue.timer", "mdmonitor-oneshot.timer", "ModemManager.service", "udisks2.service", "open-vm-tools.service", "vgauth.service"),
		},
	}
}

var unitRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._:-]{0,240}\.(service|timer|socket|path)$`)

// ValidUnit reports whether name is a systemd unit a profile may name.
func ValidUnit(name string) bool { return unitRE.MatchString(name) && !strings.Contains(name, "..") }

// parseUnit parses "system/<unit>".
func parseUnit(s string) (Service, error) {
	domain, unit, ok := strings.Cut(s, "/")
	if !ok || domain != "system" || !ValidUnit(unit) {
		return Service{}, fmt.Errorf("service %q must be system/<unit>.service|timer|socket|path", s)
	}
	return Service{Domain: domain, Label: unit}, nil
}
