package setup

import (
	"bytes"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/BurntSushi/toml"
	"github.com/GomerPiles/bivouac/internal/config"
)

// Pool contains shared routing settings and an optional Linux ZIP digest. Scale set names
// are also labels, but each listener needs its own set and session.
type Pool struct {
	URL               string   `toml:"url"`
	AppClientID       string   `toml:"app_client_id"`
	AppInstallationID int64    `toml:"app_installation_id"`
	RunnerGroup       string   `toml:"runner_group"`
	WindowsLabels     []string `toml:"windows_labels"`
	LinuxLabels       []string `toml:"linux_labels"`
	LinuxSHA256       string   `toml:"linux_sha256,omitempty"`
}

func PoolFromConfig(c *config.Config) (Pool, error) {
	g := c.GitHub
	if g.Demand != config.DemandScaleSet {
		return Pool{}, errors.New("pool export requires scale set demand")
	}
	p := Pool{URL: g.URL, AppClientID: g.AppClientID, AppInstallationID: g.AppInstallationID, RunnerGroup: g.RunnerGroup}
	var names []string
	for _, provider := range c.Providers {
		names = append(names, provider.ScaleSet)
		switch provider.Type {
		case "hcs", "winsandbox":
			if p.WindowsLabels != nil || len(provider.ScaleSetLabels) == 0 {
				return Pool{}, errors.New("pool export requires exactly one Windows provider with shared labels")
			}
			p.WindowsLabels = slices.Clone(provider.ScaleSetLabels)
		case "crosvm":
			if p.LinuxLabels != nil || len(provider.ScaleSetLabels) == 0 {
				return Pool{}, errors.New("pool export requires exactly one Crosvm provider with shared labels")
			}
			p.LinuxLabels = slices.Clone(provider.ScaleSetLabels)
		}
	}
	if err := p.validate(names...); err != nil {
		return Pool{}, err
	}
	return p, nil
}

func (p Pool) validate(names ...string) error {
	if p.LinuxSHA256 != "" && (len(p.LinuxSHA256) != 64 || strings.Trim(p.LinuxSHA256, "0123456789abcdefABCDEF") != "") {
		return errors.New("invalid Linux ZIP SHA-256 in pool file")
	}
	// Imported profiles must never redirect App authentication to another host.
	if ok, _ := regexp.MatchString(`^https://github\.com/[a-zA-Z0-9-]+(/[a-zA-Z0-9_.-]*[a-zA-Z0-9_-][a-zA-Z0-9_.-]*)?/?$`, p.URL); !ok {
		return errors.New("pool URL must identify a github.com organization or repository")
	}
	if ok, _ := regexp.MatchString(`^[a-zA-Z0-9.-]+$`, p.AppClientID); !ok || p.AppInstallationID <= 0 {
		return errors.New("pool requires a GitHub App client ID and positive installation ID")
	}
	valid := func(s string) bool {
		return s != "" && len(s) <= 255 && strings.TrimSpace(s) == s && strings.IndexFunc(s, unicode.IsControl) == -1
	}
	if !valid(p.RunnerGroup) {
		return errors.New("invalid pool runner group")
	}
	sets := [2]map[string]bool{}
	for i, labels := range [][]string{p.WindowsLabels, p.LinuxLabels} {
		if len(labels) == 0 || len(labels) > 99 {
			return errors.New("pool requires 1 to 99 shared scale set labels per OS")
		}
		sets[i] = make(map[string]bool)
		for _, label := range labels {
			key := strings.ToLower(label)
			if !valid(label) || sets[i][key] || slices.ContainsFunc(names, func(name string) bool { return strings.EqualFold(name, label) }) {
				return errors.New("pool labels must be trimmed, unique per OS and distinct from host scale set names")
			}
			sets[i][key] = true
		}
	}
	shared := 0
	for key := range sets[0] {
		if sets[1][key] {
			shared++
		}
	}
	if shared == min(len(sets[0]), len(sets[1])) {
		return errors.New("each OS needs a routing label absent from the other OS")
	}
	return nil
}

func (p Pool) Encode() ([]byte, error) {
	if err := p.validate(); err != nil {
		return nil, err
	}
	var b bytes.Buffer
	if err := toml.NewEncoder(&b).Encode(p); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func DecodePool(data []byte) (Pool, error) {
	var p Pool
	md, err := toml.Decode(string(data), &p)
	if err != nil || len(md.Undecoded()) != 0 {
		return Pool{}, errors.New("invalid pool profile or unknown settings")
	}
	// The TOML decoder also matches fields case-insensitively, allowing two
	// differently cased keys to populate one setting in an unspecified order.
	for _, key := range md.Keys() {
		if key.String() != strings.ToLower(key.String()) {
			return Pool{}, errors.New("pool profile keys must be lowercase")
		}
	}
	if err := p.validate(); err != nil {
		return Pool{}, err
	}
	return p, nil
}

// Apply populates the routing fields of a new host configuration.
func (p Pool) Apply(c *config.Config, id string) error {
	if ok, _ := regexp.MatchString(`^[0-9a-f]{16}$`, id); !ok {
		return errors.New("invalid pool host ID")
	}
	win, linux := c.Providers["windows"], c.Providers["linux"]
	if len(c.Providers) != 2 || (win.Type != "hcs" && win.Type != "winsandbox") || linux.Type != "crosvm" {
		return errors.New("pool setup requires Windows (HCS or Sandbox) and Linux (Crosvm) providers")
	}
	win.ScaleSet = config.NamePrefix + id + "-windows"
	linux.ScaleSet = config.NamePrefix + id + "-linux"
	if err := p.validate(win.ScaleSet, linux.ScaleSet); err != nil {
		return err
	}
	c.GitHub = config.GitHub{
		URL: p.URL, AppClientID: p.AppClientID, AppInstallationID: p.AppInstallationID,
		RunnerGroup: p.RunnerGroup, Demand: config.DemandScaleSet, PrivateKeySecret: "github-app-" + id,
	}
	win.ScaleSetLabels, linux.ScaleSetLabels = slices.Clone(p.WindowsLabels), slices.Clone(p.LinuxLabels)
	c.Providers["windows"], c.Providers["linux"] = win, linux
	return nil
}
