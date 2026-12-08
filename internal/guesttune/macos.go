// Package guesttune describes the background features a CI guest never needs
// and how image preparation turns them off. It builds argument arrays only;
// providers run them inside the guest.
package guesttune

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Command is one guest command. Sudo commands run as root through passwordless
// sudo; the others run as the guest agent's user.
type Command struct {
	Sudo bool     `json:"sudo,omitempty"`
	Argv []string `json:"argv"`
}

// Service is a launchd job in the agent user's GUI domain ("user") or the
// system domain ("system").
type Service struct {
	Domain string `json:"domain"`
	Label  string `json:"label"`
}

func (s Service) String() string { return s.Domain + "/" + s.Label }

// Target is the launchctl service target for uid's GUI session.
func (s Service) Target(uid int) string {
	if s.Domain == "system" {
		return "system/" + s.Label
	}
	return "gui/" + strconv.Itoa(uid) + "/" + s.Label
}

// Group is one feature a CI profile turns off unless it is kept.
type Group struct {
	Name     string
	Summary  string
	Services []Service
	Commands []Command
}

func user(labels ...string) []Service   { return services("user", labels) }
func system(labels ...string) []Service { return services("system", labels) }
func services(domain string, labels []string) []Service {
	s := make([]Service, len(labels))
	for i, l := range labels {
		s[i] = Service{Domain: domain, Label: l}
	}
	return s
}

const softwareUpdatePrefs = "/Library/Preferences/com.apple.SoftwareUpdate"

// MacOSGroups is the macOS CI profile. Labels come from macOS 27 guests;
// disabling a label a release lacks only records an override.
var MacOSGroups = []Group{
	{
		Name:    "siri",
		Summary: "Siri, Apple Intelligence, Shortcuts tool indexing and suggestions",
		Services: append(user("com.apple.siriactionsd", "com.apple.assistantd", "com.apple.Siri.agent", "com.apple.siriknowledged",
			"com.apple.siriinferenced", "com.apple.sirittsd", "com.apple.siri.context.service", "com.apple.intelligenceflowd",
			"com.apple.intelligencecontextd", "com.apple.knowledge-agent", "com.apple.suggestd", "com.apple.duetexpertd",
			"com.apple.parsecd", "com.apple.proactived", "com.apple.BiomeAgent"),
			system("com.apple.modelcatalogd", "com.apple.intelligenceplatformd")...),
		Commands: []Command{
			{Argv: []string{"defaults", "write", "com.apple.assistant.support", "Assistant Enabled", "-bool", "false"}},
			{Argv: []string{"defaults", "write", "com.apple.Siri", "StatusMenuVisible", "-bool", "false"}},
			{Argv: []string{"defaults", "write", "com.apple.Siri", "VoiceTriggerUserEnabled", "-bool", "false"}},
		},
	},
	{
		Name:     "spotlight",
		Summary:  "Spotlight indexing and its knowledge agents",
		Services: user("com.apple.corespotlightd", "com.apple.spotlightknowledged"),
		Commands: []Command{{Sudo: true, Argv: []string{"mdutil", "-a", "-i", "off"}}},
	},
	{
		Name:     "widgets",
		Summary:  "desktop and Notification Center widgets, weather, news and tips",
		Services: user("com.apple.chronod", "com.apple.weatherd", "com.apple.newsd", "com.apple.tipsd"),
	},
	{
		Name:     "media",
		Summary:  "photo and media analysis, the Photos library and shared streams",
		Services: user("com.apple.photoanalysisd", "com.apple.mediaanalysisd", "com.apple.photolibraryd", "com.apple.mediastream.mstreamd"),
	},
	{
		Name:     "personal",
		Summary:  "Home, Game Center, Find My and calling services",
		Services: user("com.apple.homed", "com.apple.gamed", "com.apple.findmy.findmylocateagent", "com.apple.callservicesd"),
	},
	{
		Name:    "updates",
		Summary: "automatic macOS and App Store update checks and downloads (softwareupdate still works)",
		Commands: []Command{
			{Sudo: true, Argv: []string{"softwareupdate", "--schedule", "off"}},
			{Sudo: true, Argv: []string{"defaults", "write", softwareUpdatePrefs, "AutomaticCheckEnabled", "-bool", "false"}},
			{Sudo: true, Argv: []string{"defaults", "write", softwareUpdatePrefs, "AutomaticDownload", "-bool", "false"}},
			{Sudo: true, Argv: []string{"defaults", "write", softwareUpdatePrefs, "ConfigDataInstall", "-bool", "false"}},
			{Sudo: true, Argv: []string{"defaults", "write", softwareUpdatePrefs, "CriticalUpdateInstall", "-bool", "false"}},
			{Sudo: true, Argv: []string{"defaults", "write", "/Library/Preferences/com.apple.commerce", "AutoUpdate", "-bool", "false"}},
		},
	},
	{
		Name:     "telemetry",
		Summary:  "diagnostic submission and trial experiments (crash reports are still written)",
		Services: system("com.apple.SubmitDiagInfo", "com.apple.triald.system"),
		Commands: []Command{{Sudo: true, Argv: []string{"defaults", "write", "/Library/Application Support/CrashReporter/DiagnosticMessagesHistory.plist", "AutoSubmit", "-bool", "false"}}},
	},
	{
		Name:     "crash_dialogs",
		Summary:  "crash dialogs that would cover UI tests",
		Commands: []Command{{Argv: []string{"defaults", "write", "com.apple.CrashReporter", "DialogType", "none"}}},
	},
	{
		Name:     "time_machine",
		Summary:  "Time Machine",
		Services: system("com.apple.backupd", "com.apple.backupd-helper"),
		Commands: []Command{{Sudo: true, Argv: []string{"tmutil", "disable"}}},
	},
	{
		Name:     "xprotect_scan",
		Summary:  "XProtect's periodic background scans (launch-time checks remain)",
		Services: system("com.apple.XProtect.daemon.scan"),
	},
	{
		Name:    "sleep",
		Summary: "system, display and disk sleep, Power Nap and the screen saver",
		Commands: []Command{
			{Sudo: true, Argv: []string{"pmset", "-a", "sleep", "0", "displaysleep", "0", "disksleep", "0", "powernap", "0"}},
			{Argv: []string{"defaults", "-currentHost", "write", "com.apple.screensaver", "idleTime", "-int", "0"}},
		},
	},
}

// MacOSGroupNames lists the profile's groups in order.
func MacOSGroupNames() []string {
	names := make([]string, len(MacOSGroups))
	for i, g := range MacOSGroups {
		names[i] = g.Name
	}
	return names
}

// Options select a profile: groups to keep on, and individual services to
// disable or keep enabled beyond the groups.
type Options struct {
	Keep            []string
	DisableServices []string
	EnableServices  []string
}

var labelRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,254}$`)

// ParseService parses "user/<label>" or "system/<label>".
func ParseService(s string) (Service, error) {
	domain, label, ok := strings.Cut(s, "/")
	if !ok || (domain != "user" && domain != "system") || !labelRE.MatchString(label) {
		return Service{}, fmt.Errorf("service %q must be user/<launchd label> or system/<launchd label>", s)
	}
	return Service{Domain: domain, Label: label}, nil
}

// Validate checks options without building a plan.
func (o Options) Validate() error {
	_, err := PlanMacOS(o)
	return err
}

// Plan is a resolved profile. Commands run first, then Disable and Enable;
// a reboot applies the launchd overrides.
type Plan struct {
	Keep     []string  `json:"keep"`
	Off      []string  `json:"off"`
	Commands []Command `json:"commands"`
	Disable  []Service `json:"disable"`
	Enable   []Service `json:"enable"`
}

// PlanMacOS resolves options against MacOSGroups.
func PlanMacOS(o Options) (Plan, error) {
	known := MacOSGroupNames()
	keep := map[string]bool{}
	for _, k := range o.Keep {
		if !slices.Contains(known, k) {
			return Plan{}, fmt.Errorf("unknown macOS prepare group %q (known: %s)", k, strings.Join(known, ", "))
		}
		if keep[k] {
			return Plan{}, fmt.Errorf("prepare group %q is kept twice", k)
		}
		keep[k] = true
	}
	enable := map[Service]bool{}
	var p Plan
	for _, s := range o.EnableServices {
		svc, err := ParseService(s)
		if err != nil {
			return Plan{}, err
		}
		if enable[svc] {
			return Plan{}, fmt.Errorf("service %q is listed twice", s)
		}
		enable[svc] = true
		p.Enable = append(p.Enable, svc)
	}
	disabled := map[Service]bool{}
	add := func(svc Service) {
		if !enable[svc] && !disabled[svc] {
			disabled[svc] = true
			p.Disable = append(p.Disable, svc)
		}
	}
	for _, g := range MacOSGroups {
		if keep[g.Name] {
			p.Keep = append(p.Keep, g.Name)
			continue
		}
		p.Off = append(p.Off, g.Name)
		p.Commands = append(p.Commands, g.Commands...)
		for _, svc := range g.Services {
			add(svc)
		}
	}
	listed := map[Service]bool{}
	for _, s := range o.DisableServices {
		svc, err := ParseService(s)
		if err != nil {
			return Plan{}, err
		}
		if enable[svc] {
			return Plan{}, fmt.Errorf("service %q is both disabled and enabled", s)
		}
		if listed[svc] {
			return Plan{}, fmt.Errorf("service %q is listed twice", s)
		}
		listed[svc] = true
		add(svc) // a no-op when a group already disables it
	}
	if p.Keep == nil {
		p.Keep = []string{}
	}
	if p.Off == nil {
		p.Off = []string{}
	}
	return p, nil
}

// SHA256 fingerprints everything the plan does, so a baseline prepared by
// another profile or another bivouac's group definitions is recognizably stale.
func (p Plan) SHA256() string {
	data, err := json.Marshal(p)
	if err != nil {
		panic(err) // plain strings and slices always marshal
	}
	sum := sha256.Sum256(append([]byte("bivouac macOS prepare profile\n"), data...))
	return hex.EncodeToString(sum[:])
}

// GuestArgv returns cmd's argument array for the guest agent.
func (c Command) GuestArgv() []string {
	if c.Sudo {
		return append([]string{"sudo", "-n"}, c.Argv...)
	}
	return slices.Clone(c.Argv)
}

// LaunchctlArgv returns the launchctl argument array that sets svc's override
// for uid (enable is false to disable). System overrides need root.
func LaunchctlArgv(svc Service, uid int, enable bool) []string {
	verb := "disable"
	if enable {
		verb = "enable"
	}
	argv := []string{"launchctl", verb, svc.Target(uid)}
	if svc.Domain == "system" {
		argv = append([]string{"sudo", "-n"}, argv...)
	}
	return argv
}

// PrintArgv returns the launchctl argument array that describes svc.
func PrintArgv(svc Service, uid int) []string {
	argv := []string{"launchctl", "print", svc.Target(uid)}
	if svc.Domain == "system" {
		argv = append([]string{"sudo", "-n"}, argv...)
	}
	return argv
}

// RunningPID reports the pid a `launchctl print` service description names,
// or 0 when the service has no running process.
func RunningPID(out []byte) int {
	for line := range strings.SplitSeq(string(out), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "pid = "); ok {
			if pid, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && pid > 0 {
				return pid
			}
		}
	}
	return 0
}

// TopArgv samples whole-guest CPU twice, five seconds apart; the second
// sample covers the interval.
var TopArgv = []string{"top", "-l", "2", "-s", "5", "-n", "0"}

// IdlePercent reads the idle share from the last "CPU usage" line of TopArgv's
// output.
func IdlePercent(out []byte) (float64, error) {
	idle := -1.0
	for line := range strings.SplitSeq(string(out), "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "CPU usage:")
		if !ok {
			continue
		}
		for field := range strings.SplitSeq(rest, ",") {
			if v, ok := strings.CutSuffix(strings.TrimSpace(field), "% idle"); ok {
				f, err := strconv.ParseFloat(v, 64)
				if err != nil || f < 0 || f > 100 {
					return 0, errors.New("unreadable idle percentage")
				}
				idle = f
			}
		}
	}
	if idle < 0 {
		return 0, errors.New("no CPU usage line")
	}
	return idle, nil
}
