// Package guesttune describes the background features a CI guest never needs
// and how image building turns them off. It builds argument arrays only;
// providers run them inside the guest.
package guesttune

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Command is one guest command. Sudo commands run as root through passwordless
// sudo; the others run as the guest agent's user.
type Command struct {
	Sudo bool     `json:"sudo,omitempty"`
	Argv []string `json:"argv"`
}

// GuestArgv returns cmd's argument array for the guest agent.
func (c Command) GuestArgv() []string {
	if c.Sudo {
		return append([]string{"sudo", "-n"}, c.Argv...)
	}
	return slices.Clone(c.Argv)
}

// Service is a background job: a launchd label in the agent user's GUI
// domain ("user") or the system domain ("system") on macOS, or a systemd
// unit ("system") on Linux.
type Service struct {
	Domain string `json:"domain"`
	Label  string `json:"label"`
}

func (s Service) String() string { return s.Domain + "/" + s.Label }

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

// Profile is one guest OS's CI profile.
type Profile struct {
	OS     string
	Groups []Group
	parse  func(string) (Service, error)
}

// ForOS returns the profile for a guest OS ("darwin" or "linux").
func ForOS(guestOS string) (Profile, error) {
	switch guestOS {
	case "darwin":
		return MacOS(), nil
	case "linux":
		return Linux(), nil
	}
	return Profile{}, fmt.Errorf("no image profile for guest OS %q", guestOS)
}

// GroupNames lists the profile's groups in order.
func (pr Profile) GroupNames() []string {
	names := make([]string, len(pr.Groups))
	for i, g := range pr.Groups {
		names[i] = g.Name
	}
	return names
}

// Options select a profile: groups to keep on, and individual services to
// disable or keep enabled beyond the groups. The vocabulary is shared by
// every guest OS; group names and service syntax are the OS's own.
type Options struct {
	Keep            []string
	DisableServices []string
	EnableServices  []string
}

// IsZero reports whether o selects the default profile.
func (o Options) IsZero() bool {
	return len(o.Keep)+len(o.DisableServices)+len(o.EnableServices) == 0
}

// Plan is a resolved profile. Commands run first, then Disable and Enable.
type Plan struct {
	OS       string    `json:"os"`
	Keep     []string  `json:"keep"`
	Off      []string  `json:"off"`
	Commands []Command `json:"commands"`
	Disable  []Service `json:"disable"`
	Enable   []Service `json:"enable"`
}

// Resolve plans o for guestOS.
func Resolve(guestOS string, o Options) (Plan, error) {
	pr, err := ForOS(guestOS)
	if err != nil {
		return Plan{}, err
	}
	return pr.Plan(o)
}

// Plan resolves o against the profile's groups.
func (pr Profile) Plan(o Options) (Plan, error) {
	known := pr.GroupNames()
	keep := map[string]bool{}
	for _, k := range o.Keep {
		if !slices.Contains(known, k) {
			return Plan{}, fmt.Errorf("unknown %s image group %q (known: %s)", pr.OS, k, strings.Join(known, ", "))
		}
		if keep[k] {
			return Plan{}, fmt.Errorf("image group %q is kept twice", k)
		}
		keep[k] = true
	}
	enable := map[Service]bool{}
	p := Plan{OS: pr.OS}
	for _, s := range o.EnableServices {
		svc, err := pr.parse(s)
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
	for _, g := range pr.Groups {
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
		svc, err := pr.parse(s)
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

// SHA256 fingerprints everything the plan does, so an image built with
// another profile or another bivouac's group definitions is recognizably stale.
func (p Plan) SHA256() string {
	data, err := json.Marshal(p)
	if err != nil {
		panic(err) // plain strings and slices always marshal
	}
	sum := sha256.Sum256(append([]byte("bivouac image profile\n"), data...))
	return hex.EncodeToString(sum[:])
}

// Labels returns the plan's service labels in order.
func Labels(services []Service) []string {
	out := make([]string, len(services))
	for i, s := range services {
		out[i] = s.Label
	}
	return out
}
