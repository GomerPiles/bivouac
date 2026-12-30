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

// Pool contains shared routing settings and an optional Linux asset digest.
// One pool file can enroll Windows hosts, macOS hosts, or both into
// the same GitHub organization or repository. Each listener still gets its own
// host-unique scale set name and session.
type Pool struct {
	URL               string   `toml:"url"`
	AppClientID       string   `toml:"app_client_id"`
	AppInstallationID int64    `toml:"app_installation_id"`
	RunnerGroup       string   `toml:"runner_group"`
	WindowsLabels     []string `toml:"windows_labels,omitempty"`
	LinuxLabels       []string `toml:"linux_labels,omitempty"`
	MacOSLabels       []string `toml:"macos_labels,omitempty"`
	LinuxARM64Labels  []string `toml:"linux_arm64_labels,omitempty"`
	LinuxSHA256       string   `toml:"linux_sha256,omitempty"`
	RuntimeSHA256     string   `toml:"runtime_sha256,omitempty"`
}

func DefaultWindowsLabels() []string    { return []string{"self-hosted", "Windows", "X64"} }
func DefaultLinuxLabels() []string      { return []string{"self-hosted", "Linux", "X64"} }
func DefaultMacOSLabels() []string      { return []string{"self-hosted", "macOS", "ARM64"} }
func DefaultLinuxARM64Labels() []string { return []string{"self-hosted", "Linux", "ARM64"} }

func PoolFromConfig(c *config.Config) (Pool, error) {
	g := c.GitHub
	if g.Demand != config.DemandScaleSet {
		return Pool{}, errors.New("pool export requires scale set demand")
	}
	p := Pool{URL: g.URL, AppClientID: g.AppClientID, AppInstallationID: g.AppInstallationID, RunnerGroup: g.RunnerGroup}
	var names []string
	for _, name := range c.ProviderNames() {
		provider := c.Providers[name]
		names = append(names, provider.ScaleSet)
		switch provider.Type {
		case "hcs", "winsandbox":
			if p.WindowsLabels != nil || len(provider.ScaleSetLabels) == 0 {
				return Pool{}, errors.New("pool export requires at most one Windows provider with shared labels")
			}
			p.WindowsLabels = slices.Clone(provider.ScaleSetLabels)
		case "crosvm":
			if p.LinuxLabels != nil || len(provider.ScaleSetLabels) == 0 {
				return Pool{}, errors.New("pool export requires at most one Linux x64 provider with shared labels")
			}
			p.LinuxLabels = slices.Clone(provider.ScaleSetLabels)
		case "vz":
			switch provider.ImageOS() {
			case "darwin":
				if p.MacOSLabels != nil || len(provider.ScaleSetLabels) == 0 {
					return Pool{}, errors.New("pool export requires at most one macOS provider with shared labels")
				}
				p.MacOSLabels = slices.Clone(provider.ScaleSetLabels)
			case "linux":
				if p.LinuxARM64Labels != nil || len(provider.ScaleSetLabels) == 0 {
					return Pool{}, errors.New("pool export requires at most one Linux ARM64 provider with shared labels")
				}
				p.LinuxARM64Labels = slices.Clone(provider.ScaleSetLabels)
			default:
				return Pool{}, errors.New("pool export requires a macOS or Linux VZ provider")
			}
		}
	}
	if err := p.validate(names...); err != nil {
		return Pool{}, err
	}
	return p, nil
}

// Validate checks URL pinning, GitHub App identifiers, runner group, and
// pairwise routing label distinctness across all populated OS targets.
func (p Pool) Validate() error { return p.validate() }

func (p Pool) validate(names ...string) error {
	if p.LinuxSHA256 != "" && (len(p.LinuxSHA256) != 64 || strings.Trim(p.LinuxSHA256, "0123456789abcdefABCDEF") != "") {
		return errors.New("invalid Linux ZIP SHA-256 in pool file")
	}
	if p.RuntimeSHA256 != "" && (p.LinuxSHA256 != "" || len(p.LinuxLabels) == 0 || len(p.RuntimeSHA256) != 64 || strings.Trim(p.RuntimeSHA256, "0123456789abcdefABCDEF") != "") {
		return errors.New("runtime_sha256 needs a SHA-256, Linux x64 labels and no Linux ZIP digest")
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
	targets := [][]string{p.WindowsLabels, p.LinuxLabels, p.MacOSLabels, p.LinuxARM64Labels}
	var sets []map[string]bool
	for _, labels := range targets {
		if len(labels) == 0 {
			continue
		}
		if len(labels) > 99 {
			return errors.New("pool requires 1 to 99 shared scale set labels per OS")
		}
		set := make(map[string]bool, len(labels))
		for _, label := range labels {
			key := strings.ToLower(label)
			if !valid(label) || set[key] || slices.ContainsFunc(names, func(name string) bool { return strings.EqualFold(name, label) }) {
				return errors.New("pool labels must be trimmed, unique per OS and distinct from host scale set names")
			}
			set[key] = true
		}
		sets = append(sets, set)
	}
	if len(sets) == 0 {
		return errors.New("pool requires shared scale set labels for at least one OS")
	}
	for i := range sets {
		for j := i + 1; j < len(sets); j++ {
			shared := 0
			for key := range sets[i] {
				if sets[j][key] {
					shared++
				}
			}
			if shared == min(len(sets[i]), len(sets[j])) {
				return errors.New("each OS needs a routing label absent from every other OS")
			}
		}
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

// Apply populates the routing fields of a new host configuration without
// mutating c on error. Supports Windows (HCS/Sandbox and/or Crosvm) and macOS
// (VZ macOS and/or VZ Linux ARM64) provider topologies.
func (p Pool) Apply(c *config.Config, id string) error {
	if ok, _ := regexp.MatchString(`^[0-9a-f]{16}$`, id); !ok {
		return errors.New("invalid pool host ID")
	}
	if len(c.Providers) == 0 {
		return errors.New("pool setup requires at least one provider")
	}
	updated := make(map[string]config.Provider, len(c.Providers))
	var names []string
	var winSeen, crosvmSeen, macSeen, linuxARM64Seen bool
	for name, prov := range c.Providers {
		var labels []string
		switch prov.Type {
		case "hcs", "winsandbox":
			if name != "windows" || winSeen {
				return errors.New("pool setup requires Windows provider named \"windows\"")
			}
			winSeen = true
			if len(p.WindowsLabels) == 0 {
				return errors.New("pool profile has no windows_labels for this Windows host")
			}
			labels = p.WindowsLabels
		case "crosvm":
			if name != "linux" || crosvmSeen {
				return errors.New("pool setup requires Crosvm provider named \"linux\"")
			}
			crosvmSeen = true
			if len(p.LinuxLabels) == 0 {
				return errors.New("pool profile has no linux_labels for this Linux x64 provider")
			}
			labels = p.LinuxLabels
		case "vz":
			switch prov.ImageOS() {
			case "darwin":
				if name != "macos" || macSeen {
					return errors.New("pool setup requires macOS VZ provider named \"macos\"")
				}
				macSeen = true
				if len(p.MacOSLabels) == 0 {
					return errors.New("pool profile has no macos_labels for this macOS host")
				}
				labels = p.MacOSLabels
			case "linux":
				if name != "linux" || linuxARM64Seen {
					return errors.New("pool setup requires Linux VZ provider named \"linux\"")
				}
				linuxARM64Seen = true
				if len(p.LinuxARM64Labels) == 0 {
					return errors.New("pool profile has no linux_arm64_labels for this Linux ARM64 provider")
				}
				labels = p.LinuxARM64Labels
			default:
				return errors.New("unsupported VZ guest OS in pool setup")
			}
		default:
			return errors.New("unsupported provider type in pool setup")
		}
		prov.ScaleSet = config.NamePrefix + id + "-" + name
		prov.ScaleSetLabels = slices.Clone(labels)
		names = append(names, prov.ScaleSet)
		updated[name] = prov
	}
	if (winSeen || crosvmSeen) && (macSeen || linuxARM64Seen) {
		return errors.New("cannot mix Windows and macOS providers in one host configuration")
	}
	if err := p.validate(names...); err != nil {
		return err
	}
	c.GitHub = config.GitHub{
		URL: p.URL, AppClientID: p.AppClientID, AppInstallationID: p.AppInstallationID,
		RunnerGroup: p.RunnerGroup, Demand: config.DemandScaleSet, PrivateKeySecret: "github-app-" + id,
	}
	c.Providers = updated
	return nil
}
