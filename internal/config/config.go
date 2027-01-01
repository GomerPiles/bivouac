// Package config loads and validates bivouac's single TOML config file. The
// file never holds secrets; it names credential-store items instead.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/GomerPiles/bivouac/internal/guestagent"
	"github.com/GomerPiles/bivouac/internal/guesttune"
	"github.com/GomerPiles/bivouac/internal/selfupdate"
	"github.com/GomerPiles/bivouac/internal/vzrecipe"

	"github.com/BurntSushi/toml"
)

// NamePrefix starts every VM and runner name bivouac creates. Baselines may
// never carry it, so cleanup cannot match one.
const NamePrefix = "bivouac-"

// Demand selects how bivouac learns that a job wants a runner.
type Demand string

const (
	// DemandScaleSet long-polls a runner scale set; one guest per assigned job.
	DemandScaleSet Demand = "scaleset"
	// DemandJIT keeps a small idle pool of JIT-registered ephemeral runners.
	DemandJIT Demand = "jit"
)

// Config is the whole file.
type Config struct {
	Cache     Cache               `toml:"cache"`
	Update    Update              `toml:"update"`
	Presence  Presence            `toml:"presence"`
	GitHub    GitHub              `toml:"github"`
	Budget    Budget              `toml:"budget"`
	Providers map[string]Provider `toml:"providers"`
}

// Update configures signed bivouac binary update checks.
type Update struct {
	// Repo overrides the GitHub owner/repo release source (default GomerPiles/bivouac).
	Repo string `toml:"repo"`
	// PublicKey optionally overrides the ML-DSA-87 release signing public key (mldsa87:<base64>).
	PublicKey string `toml:"public_key"`
}

// PresenceAction selects how the manager responds when interactive host use
// resumes while operator mode is on.
type PresenceAction string

const (
	// PresenceDrain stops new admissions, lets active jobs finish, disposes
	// their guests, and pauses until the host is away again.
	PresenceDrain PresenceAction = "drain"
	// PresenceStop cancels active jobs and tears down guests immediately when
	// interactive use resumes.
	PresenceStop PresenceAction = "stop"
)

// Presence configures optional host-use auto-pause. Disabled by default.
type Presence struct {
	Enabled      bool           `toml:"enabled"`
	IdleAfter    Duration       `toml:"idle_after"`
	ResumeOnLock bool           `toml:"resume_on_lock"`
	LockGrace    Duration       `toml:"lock_grace"`
	OnActive     PresenceAction `toml:"on_active"`
}

// Cache configures the guest download accelerator. No credentials. Enabled,
// ReleaseProxy and StoreUploads default on; see applyCacheDefaults.
type Cache struct {
	MaxConnections int  `toml:"max_connections"`
	Enabled        bool `toml:"enabled"`
	ReleaseProxy   bool `toml:"release_proxy"`
	// ContainerImages caches registry blobs pulled by guest container engines.
	ContainerImages bool   `toml:"container_images"`
	StoreUploads    bool   `toml:"store_uploads"`
	Listen          string `toml:"listen"`
	GuestHost       string `toml:"guest_host"`
	MaxGB           int64  `toml:"max_gb"`
	MaxObjectMB     int64  `toml:"max_object_mb"`
}

// GitHub names the App and where runners register.
type GitHub struct {
	// URL is the organization or repository runners register with, for
	// example https://github.com/example-org.
	URL string `toml:"url"`
	// AppClientID is the GitHub App's client ID (its numeric app ID also works).
	AppClientID string `toml:"app_client_id"`
	// AppInstallationID is the App's installation on the org or repo.
	AppInstallationID int64 `toml:"app_installation_id"`
	// PrivateKeySecret names the credential-store item holding the App's PEM key.
	PrivateKeySecret string `toml:"private_key_secret"`
	// Demand is "scaleset" (default) or "jit".
	Demand Demand `toml:"demand"`
	// RunnerGroup is the runner group scale sets and JIT runners join.
	RunnerGroup string `toml:"runner_group"`
}

// Budget bounds host usage.
type Budget struct {
	// MaxInstances is the host-wide guest limit across providers.
	MaxInstances int `toml:"max_instances"`
	// MaxPendingCleanup pauses provisioning at this many deleted guests awaiting deregistration.
	MaxPendingCleanup int `toml:"max_pending_cleanup"`
	// ReserveCPU and ReserveMemoryGB stay free for the host's own use.
	ReserveCPU      int `toml:"reserve_cpu"`
	ReserveMemoryGB int `toml:"reserve_memory_gb"`
	// JobTimeout is the per-job wall-clock ceiling from guest creation.
	JobTimeout Duration `toml:"job_timeout"`
	// IdleTimeout retires a registered runner that never receives a job.
	IdleTimeout Duration `toml:"idle_timeout"`
	// ReadyTimeout bounds boot until the guest agent answers.
	ReadyTimeout Duration `toml:"ready_timeout"`
	// SweepIdleTimeout retires a sweep runner (started after a session opens
	// or a label-matched job is detected) that finds no queued job.
	SweepIdleTimeout Duration `toml:"sweep_idle_timeout"`
}

// Provider is one guest type on one virtualization engine. Each provider has
// exactly one scale set (or JIT label set).
type Provider struct {
	// Type is the engine: "vz" (macOS Virtualization.framework), "crosvm",
	// "hcs" or "winsandbox" (Windows).
	Type string `toml:"type"`
	// ScaleSet is the scale set name, which is always one of its labels.
	ScaleSet string `toml:"scaleset"`
	// ScaleSetLabels are extra scale set labels, so workflows can target it
	// with a label array (demand = "scaleset").
	ScaleSetLabels []string `toml:"scaleset_labels"`
	// Labels are the JIT-mode runner labels (demand = "jit").
	Labels []string `toml:"labels"`
	// MaxInstances caps this provider; 0 means the host budget decides.
	MaxInstances int `toml:"max_instances"`
	// IdlePool is the JIT-mode number of registered runners kept waiting.
	IdlePool int `toml:"idle_pool"`
	// VZ holds engine-specific settings when Type is "vz".
	VZ     *VZ     `toml:"vz"`
	Crosvm *Crosvm `toml:"crosvm"`
	HCS    *HCS    `toml:"hcs"`
	// WinSandbox holds the settings when Type is "winsandbox".
	WinSandbox *WinSandbox `toml:"winsandbox"`
	// Image is the CI profile `bivouac image build` applies to this
	// provider's baseline. Omitted, every group is turned off.
	Image Image `toml:"image"`
}

// HCS runs Windows guests through bivouac's own VM host. Image names one of
// the VM host's administrator-configured images; GuestName and GuestUser are
// that prepared image's Windows computer name and console user.
type HCS struct {
	Experimental  bool   `toml:"experimental"`
	Image         string `toml:"image"`
	GuestName     string `toml:"guest_name"`
	GuestUser     string `toml:"guest_user"`
	CPU           int    `toml:"cpu"`
	MemoryGB      int    `toml:"memory_gb"`
	LazyMemory    bool   `toml:"lazy_memory"`
	GPU           bool   `toml:"gpu"`
	RunnerDir     string `toml:"runner_dir"`
	RunnerArchive string `toml:"runner_archive"`
	RunnerSHA256  string `toml:"runner_sha256"`
}

// WinSandbox runs Windows guests in Windows Sandbox, unelevated. Networking
// is always enabled. Each sandbox session leaks host kernel pool until
// reboot, so admission warns, then stops, at these percentages of physical
// memory (0 selects 25 and 50).
type WinSandbox struct {
	Window                 string `toml:"window,omitempty"`
	Trusted                bool   `toml:"trusted"`
	RunnerArchive          string `toml:"runner_archive"`
	RunnerSHA256           string `toml:"runner_sha256"`
	Experimental           bool   `toml:"experimental"`
	MemoryGB               int    `toml:"memory_gb"`
	GPU                    bool   `toml:"gpu"`
	KernelPoolWarnPercent  int    `toml:"kernel_pool_warn_percent"`
	KernelPoolLimitPercent int    `toml:"kernel_pool_limit_percent"`
}

const DefaultSandboxWindow = "minimized"

func ValidSandboxWindow(mode string) bool {
	return mode == DefaultSandboxWindow || mode == "hidden" || mode == "visible"
}

// KernelPoolPercents returns the effective warn and limit thresholds.
func (w WinSandbox) KernelPoolPercents() (warn, limit int) {
	warn, limit = w.KernelPoolWarnPercent, w.KernelPoolLimitPercent
	if warn == 0 {
		warn = 25
	}
	if limit == 0 {
		limit = 50
	}
	return warn, limit
}

type Crosvm struct {
	ManagedRuntime  bool   `toml:"managed_runtime,omitempty"`
	ManagedHelper   bool   `toml:"managed_helper,omitempty"`
	CloudRoot       bool   `toml:"cloud_root,omitempty"`
	Experimental    bool   `toml:"experimental"`
	Root            string `toml:"root"`
	Binary          string `toml:"binary,omitempty"`
	BinarySHA256    string `toml:"binary_sha256,omitempty"`
	GfxstreamSHA256 string `toml:"gfxstream_sha256,omitempty"`
	QemuImg         string `toml:"qemu_img,omitempty"`
	BaselineName    string `toml:"baseline_name"`
	Baseline        string `toml:"baseline"`
	Kernel          string `toml:"kernel"`
	KernelSHA256    string `toml:"kernel_sha256"`
	Initrd          string `toml:"initrd"`
	InitrdSHA256    string `toml:"initrd_sha256"`
	Helper          string `toml:"helper"`
	SSHKey          string `toml:"ssh_key"`
	User            string `toml:"user"`
	CPU             int    `toml:"cpu"`
	MemoryGB        int    `toml:"memory_gb"`
	GPU             bool   `toml:"gpu"`
}

// VZ configures the macOS provider. Guests are clones of a baseline in
// bivouac's VM store, run by bivouac's own VM helper. What the image
// provides (such as the runner directory) is in the baseline's manifest.
type VZ struct {
	// GuestOS selects darwin (default) or linux ARM64 runner guests.
	GuestOS string `toml:"guest_os"`
	// Helper is the matching static Linux/arm64 executable, for Linux runners.
	Helper  string    `toml:"helper"`
	Network VZNetwork `toml:"network"`
	// Containers optionally adds an isolated Linux engine clone to each job.
	Containers *Containers `toml:"containers"`
	// Baseline is the local VM each job is cloned from. Never started.
	Baseline string `toml:"baseline"`
	// CPU and MemoryGB size each clone; 0 keeps the baseline's values.
	CPU      int `toml:"cpu"`
	MemoryGB int `toml:"memory_gb"`
	// Machine holds typed options for how runner guests run.
	Machine Machine `toml:"machine"`
	// HostVMLimit is Apple's concurrent macOS guest ceiling per host.
	HostVMLimit int `toml:"host_vm_limit"`
	// ForeignSlots are guests another manager (Tartelet) may be running at
	// the same time; bivouac also counts running VMs it does not own.
	ForeignSlots int `toml:"foreign_slots"`
	// BootstrapShare is an optional host directory shared read-only into the
	// guest (as /Volumes/My Shared Files/bivouac). Empty means no share.
	BootstrapShare string `toml:"bootstrap_share"`
}

// Image selects what `bivouac image build` turns off in a provider's image.
// The keys are shared by every backend; group names and service syntax are
// the guest OS's own.
type Image struct {
	// Keep lists profile groups to leave on (see bivouac config example).
	Keep []string `toml:"keep"`
	// DisableServices and EnableServices name extra background jobs: macOS
	// user/<launchd label> or system/<launchd label>, Linux system/<unit>.
	// Enabling overrides a group.
	DisableServices []string `toml:"disable_services"`
	EnableServices  []string `toml:"enable_services"`
	// SettleTimeout bounds each wait for a macOS guest to go idle (default 15m).
	SettleTimeout Duration `toml:"settle_timeout"`
	// MaxAge warns in `image status` and `doctor` when a baseline is older than this duration.
	MaxAge Duration `toml:"max_age"`
	// AutoRefresh enables opt-in idle background blue/green refreshes (Linux vz only).
	AutoRefresh bool `toml:"auto_refresh"`
	// RefreshInterval sets how often AutoRefresh rebuilds a baseline (default 336h / 14d, min 24h).
	RefreshInterval Duration `toml:"refresh_interval"`
}

// EffectiveRefreshInterval returns RefreshInterval or the 14-day default.
func (p Image) EffectiveRefreshInterval() time.Duration {
	if p.RefreshInterval.Duration > 0 {
		return p.RefreshInterval.Duration
	}
	return 14 * 24 * time.Hour
}

// Options returns the profile selection.
func (p Image) Options() guesttune.Options {
	return guesttune.Options{Keep: p.Keep, DisableServices: p.DisableServices, EnableServices: p.EnableServices}
}

// ImageOS is the guest OS whose profile p.Image selects, or "" when the
// provider's images take no profile.
func (p Provider) ImageOS() string {
	if p.Type == "vz" && p.VZ != nil {
		return p.VZ.RunnerOS()
	}
	return ""
}

func (p Provider) validateImage() error {
	osName := p.ImageOS()
	if osName == "" {
		if !p.Image.Options().IsZero() || p.Image.SettleTimeout.Duration != 0 || p.Image.MaxAge.Duration != 0 || p.Image.AutoRefresh || p.Image.RefreshInterval.Duration != 0 {
			return fmt.Errorf("image profiles are not available for %s providers yet", p.Type)
		}
		return nil
	}
	if _, err := guesttune.Resolve(osName, p.Image.Options()); err != nil {
		return fmt.Errorf("image: %w", err)
	}
	if t := p.Image.SettleTimeout.Duration; t < 0 || t > 2*time.Hour || (osName != "darwin" && t != 0) {
		return errors.New("image.settle_timeout applies to macOS guests, 0 (15m) up to 2h")
	}
	if p.Image.MaxAge.Duration < 0 {
		return errors.New("image.max_age cannot be negative")
	}
	if p.Image.RefreshInterval.Duration < 0 {
		return errors.New("image.refresh_interval cannot be negative")
	}
	if p.Image.AutoRefresh && osName != "linux" {
		return errors.New("image.auto_refresh is supported only for Linux vz providers")
	}
	if p.Image.RefreshInterval.Duration > 0 && p.Image.RefreshInterval.Duration < 24*time.Hour {
		return errors.New("image.refresh_interval must be at least 24h")
	}
	return nil
}

// RunnerOS includes the default for programmatically constructed configs.
func (v VZ) RunnerOS() string {
	if v.GuestOS == "" {
		return "darwin"
	}
	return v.GuestOS
}

// Machine is how a guest runs. Zero values keep the baseline manifest's or
// the framework's defaults. There is deliberately no raw option
// passthrough: each option is typed and validated, here and against the
// baseline's OS and the host when a guest is created.
type Machine struct {
	// Display overrides the baseline's display size (and pixel density);
	// macOS guests only.
	Display Display `toml:"display"`
	// DiskSync is "none" (the default: guest flushes are ignored, which is
	// faster and safe because guests are deleted after one job), "fsync", or
	// "full" (guest flushes reach the host disk).
	DiskSync string `toml:"disk_sync"`
	// NestedVirtualization lets the guest run VMs of its own (such as
	// /dev/kvm for containers). Apple's framework offers it to Linux guests
	// on an M3 or newer chip with macOS 15 or later.
	NestedVirtualization bool `toml:"nested_virtualization"`
}

// Display is a guest display size in pixels, with an optional density.
type Display struct {
	Width  int `toml:"width"`
	Height int `toml:"height"`
	PPI    int `toml:"ppi"`
}

func (m Machine) validate() error {
	d := m.Display
	if (d.Width == 0) != (d.Height == 0) || d.Width < 0 || d.Height < 0 || d.Width > 16384 || d.Height > 16384 || d.PPI < 0 || d.PPI > 1000 {
		return errors.New("machine.display needs width and height in 1..16384 and an optional ppi in 1..1000")
	}
	switch m.DiskSync {
	case "", "full", "fsync", "none":
		return nil
	}
	return errors.New("machine.disk_sync must be full, fsync, or none")
}

// Containers is deliberately limited to Linux guests from a local
// Tart-format baseline. No host daemon, arbitrary socket, launch options, or
// host mounts are configurable.
type Containers struct {
	Engine   string `toml:"engine"` // docker or podman
	Baseline string `toml:"baseline"`
	CPU      int    `toml:"cpu"`
	MemoryGB int    `toml:"memory_gb"`
	// Helper is a Linux/arm64 bivouac binary built alongside the host binary.
	Helper string `toml:"helper"`
	// Machine holds typed options for the engine VM; it has no display.
	Machine Machine `toml:"machine"`
}

// Duration is a TOML string such as "30m".
type Duration struct{ time.Duration }

// UnmarshalText parses the duration.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// MarshalText formats the duration.
func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// Load reads and validates the file at path.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse validates TOML text.
func Parse(data []byte) (*Config, error) {
	var c Config
	md, err := toml.Decode(string(data), &c)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		return nil, fmt.Errorf("config: unknown keys: %s", strings.Join(keys, ", "))
	}
	// The TOML decoder matches struct fields case-insensitively while
	// md.IsDefined is case-sensitive, so non-lowercase keys would silently
	// lose explicit settings or compete in an unspecified order.
	for _, k := range md.Keys() {
		if s := k.String(); s != strings.ToLower(s) {
			return nil, fmt.Errorf("config: keys must be lowercase: %s", s)
		}
	}
	c.applyDefaults()
	c.applyCacheDefaults(md)
	c.applyPresenceDefaults(md)
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) applyPresenceDefaults(md toml.MetaData) {
	if !c.Presence.Enabled {
		return
	}
	if !md.IsDefined("presence", "resume_on_lock") {
		c.Presence.ResumeOnLock = true
	}
	if !md.IsDefined("presence", "idle_after") {
		c.Presence.IdleAfter = Duration{10 * time.Minute}
	}
	if !md.IsDefined("presence", "lock_grace") {
		c.Presence.LockGrace = Duration{30 * time.Second}
	}
	if c.Presence.OnActive == "" {
		c.Presence.OnActive = PresenceDrain
	}
}

// applyCacheDefaults turns caching on unless the file says otherwise: guests
// are disposable, and a lost cache falls back upstream. Windows Sandbox and
// isolated container pairs have no cache transport, so they keep it off.
func (c *Config) applyCacheDefaults(md toml.MetaData) {
	if !md.IsDefined("cache", "enabled") {
		c.Cache.Enabled = len(c.Providers) > 0
		for _, p := range c.Providers {
			if p.Type == "winsandbox" || (p.VZ != nil && p.VZ.Containers != nil) {
				c.Cache.Enabled = false
			}
		}
	}
	if !c.Cache.Enabled {
		return
	}
	if !md.IsDefined("cache", "release_proxy") {
		c.Cache.ReleaseProxy = true
	}
	if !md.IsDefined("cache", "store_uploads") {
		c.Cache.StoreUploads = true
	}
}

func (c *Config) applyDefaults() {
	isIsolatedCache := false
	for _, p := range c.Providers {
		if p.WinSandbox != nil && p.WinSandbox.Window == "" {
			p.WinSandbox.Window = DefaultSandboxWindow
		}
		if p.Type == "crosvm" || p.Type == "hcs" || p.Type == "vz" || p.Type == "winsandbox" {
			isIsolatedCache = true
		}
	}
	if c.Cache.Listen == "" {
		// Guests use dedicated transports; the service never needs a LAN bind.
		c.Cache.Listen = "0.0.0.0:0"
		if isIsolatedCache {
			c.Cache.Listen = "127.0.0.1:0"
		}
	}
	if isIsolatedCache && c.Cache.GuestHost == "" {
		c.Cache.GuestHost = "127.0.0.1"
	}
	if c.Cache.MaxConnections == 0 {
		c.Cache.MaxConnections = 256
	}
	if c.Cache.MaxGB == 0 {
		c.Cache.MaxGB = 20
	}
	if c.Cache.MaxObjectMB == 0 {
		c.Cache.MaxObjectMB = 2048
	}
	if c.GitHub.Demand == "" {
		c.GitHub.Demand = DemandScaleSet
	}
	if c.GitHub.RunnerGroup == "" {
		c.GitHub.RunnerGroup = "default"
	}
	if c.Budget.MaxInstances == 0 {
		c.Budget.MaxInstances = 1
	}
	if c.Budget.MaxPendingCleanup == 0 {
		c.Budget.MaxPendingCleanup = 2
	}
	if c.Budget.JobTimeout.Duration == 0 {
		c.Budget.JobTimeout.Duration = 2 * time.Hour
	}
	if c.Budget.IdleTimeout.Duration == 0 {
		c.Budget.IdleTimeout.Duration = 10 * time.Minute
	}
	if c.Budget.ReadyTimeout.Duration == 0 {
		c.Budget.ReadyTimeout.Duration = 3 * time.Minute
	}
	if c.Budget.SweepIdleTimeout.Duration == 0 {
		c.Budget.SweepIdleTimeout.Duration = 90 * time.Second
	}
	for name, p := range c.Providers {
		if p.Type == "vz" && p.VZ != nil {
			p.VZ.Network = p.VZ.Network.WithDefaults()
			if p.VZ.RunnerOS() == "linux" && p.VZ.Baseline == "" {
				p.VZ.Baseline = vzrecipe.DefaultName
			}
			if p.VZ.HostVMLimit == 0 && p.VZ.RunnerOS() == "darwin" {
				p.VZ.HostVMLimit = 2
			}
		}
		c.Providers[name] = p
	}
}

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,30}$`)

// Validate checks cross-field rules.
func (c *Config) Validate() error {
	var errs []error
	if c.Presence.OnActive != "" && c.Presence.OnActive != PresenceDrain && c.Presence.OnActive != PresenceStop {
		errs = append(errs, fmt.Errorf("presence.on_active must be %q or %q", PresenceDrain, PresenceStop))
	}
	if c.Presence.IdleAfter.Duration < 0 || c.Presence.IdleAfter.Duration > 24*time.Hour {
		errs = append(errs, errors.New("presence.idle_after must be 0..24h"))
	}
	if c.Presence.LockGrace.Duration < 0 || c.Presence.LockGrace.Duration > time.Hour {
		errs = append(errs, errors.New("presence.lock_grace must be 0..1h"))
	}
	if c.Presence.Enabled {
		if c.Presence.IdleAfter.Duration == 0 && !c.Presence.ResumeOnLock {
			errs = append(errs, errors.New("presence.enabled requires presence.idle_after > 0 or presence.resume_on_lock = true"))
		}
		if c.Presence.OnActive == "" {
			errs = append(errs, fmt.Errorf("presence.on_active must be %q or %q", PresenceDrain, PresenceStop))
		}
	}
	if c.Cache.ReleaseProxy && !c.Cache.Enabled {
		errs = append(errs, errors.New("cache.release_proxy requires cache.enabled"))
	}
	if c.Cache.ContainerImages && !c.Cache.ReleaseProxy {
		errs = append(errs, errors.New("cache.container_images requires cache.release_proxy"))
	}
	if c.Cache.StoreUploads && !c.Cache.Enabled {
		errs = append(errs, errors.New("cache.store_uploads requires cache.enabled"))
	}
	if c.Cache.MaxConnections < 0 || c.Cache.MaxConnections > 65536 {
		errs = append(errs, errors.New("cache.max_connections must be 1..65536"))
	}
	if c.Cache.Enabled {
		if ip := net.ParseIP(c.Cache.GuestHost); ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			errs = append(errs, errors.New("cache.guest_host must be a literal service identity IP"))
		}
		if _, _, err := net.SplitHostPort(c.Cache.Listen); err != nil {
			errs = append(errs, errors.New("cache.listen must be host:port"))
		}
		if c.Cache.MaxGB < 1 || c.Cache.MaxGB > 1024 || c.Cache.MaxObjectMB < 1 || c.Cache.MaxObjectMB > c.Cache.MaxGB*1024 {
			errs = append(errs, errors.New("cache limits must be positive, max_gb <= 1024, and max_object_mb must fit max_gb"))
		}
	}
	if c.Update.Repo != "" && !selfupdate.ValidRepo(c.Update.Repo) {
		errs = append(errs, errors.New("update.repo must be owner/name"))
	}
	if c.Update.PublicKey != "" {
		if _, err := selfupdate.ParsePublicKey(c.Update.PublicKey); err != nil {
			errs = append(errs, fmt.Errorf("update.public_key: %w", err))
		}
	}
	u, err := url.Parse(c.GitHub.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || strings.Trim(u.Path, "/") == "" {
		errs = append(errs, errors.New("github.url must be https://host/org or https://host/org/repo"))
	}
	if c.GitHub.AppClientID == "" {
		errs = append(errs, errors.New("github.app_client_id is required"))
	}
	if c.GitHub.AppInstallationID == 0 {
		errs = append(errs, errors.New("github.app_installation_id is required"))
	}
	if c.GitHub.PrivateKeySecret == "" {
		errs = append(errs, errors.New("github.private_key_secret is required"))
	}
	if c.GitHub.Demand != DemandScaleSet && c.GitHub.Demand != DemandJIT {
		errs = append(errs, fmt.Errorf("github.demand must be %q or %q", DemandScaleSet, DemandJIT))
	}
	if c.Budget.MaxInstances < 1 {
		errs = append(errs, errors.New("budget.max_instances must be at least 1"))
	}
	if c.Budget.MaxPendingCleanup < 1 {
		errs = append(errs, errors.New("budget.max_pending_cleanup must be at least 1"))
	}
	if c.Budget.ReserveCPU < 0 || c.Budget.ReserveMemoryGB < 0 {
		errs = append(errs, errors.New("budget reservations cannot be negative"))
	}
	if c.Budget.JobTimeout.Duration < 0 || c.Budget.IdleTimeout.Duration < 0 || c.Budget.ReadyTimeout.Duration < 0 || c.Budget.SweepIdleTimeout.Duration < 0 {
		errs = append(errs, errors.New("budget durations cannot be negative"))
	}
	if len(c.Providers) == 0 {
		errs = append(errs, errors.New("at least one [providers.<name>] is required"))
	}
	names := make([]string, 0, len(c.Providers))
	for name := range c.Providers {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		p := c.Providers[name]
		if !nameRE.MatchString(name) {
			errs = append(errs, fmt.Errorf("provider %q: name must match %s", name, nameRE))
		}
		switch c.GitHub.Demand {
		case DemandScaleSet:
			if p.ScaleSet == "" {
				errs = append(errs, fmt.Errorf("provider %q: scaleset is required", name))
			} else if !strings.HasPrefix(p.ScaleSet, NamePrefix) {
				errs = append(errs, fmt.Errorf("provider %q: scaleset must start with %q", name, NamePrefix))
			}
			seen := map[string]bool{strings.ToLower(p.ScaleSet): true}
			for _, label := range p.ScaleSetLabels {
				if strings.TrimSpace(label) != label || label == "" || len(label) > 255 || seen[strings.ToLower(label)] {
					errs = append(errs, fmt.Errorf("provider %q: scaleset_labels must be nonempty, trimmed, unique, and differ from the scaleset name", name))
				}
				seen[strings.ToLower(label)] = true
			}
			if len(p.ScaleSetLabels) > 99 {
				errs = append(errs, fmt.Errorf("provider %q: scaleset_labels allow at most 99 entries", name))
			}
		case DemandJIT:
			if len(p.Labels) == 0 {
				errs = append(errs, fmt.Errorf("provider %q: labels are required for jit demand", name))
			}
			isolated := false
			seen := map[string]bool{}
			for _, label := range p.Labels {
				if strings.HasPrefix(label, NamePrefix) {
					isolated = true
				}
				if strings.TrimSpace(label) == "" || seen[strings.ToLower(label)] {
					errs = append(errs, fmt.Errorf("provider %q: labels must be nonempty and unique", name))
				}
				seen[strings.ToLower(label)] = true
			}
			if !isolated || len(p.Labels) > 100 {
				errs = append(errs, fmt.Errorf("provider %q: jit labels need a bivouac- label and at most 100 entries", name))
			}
			if p.IdlePool < 1 || p.IdlePool > c.Budget.MaxInstances || (p.MaxInstances > 0 && p.IdlePool > p.MaxInstances) {
				errs = append(errs, fmt.Errorf("provider %q: idle_pool must be positive and fit instance budgets", name))
			}
		}
		if p.MaxInstances < 0 {
			errs = append(errs, fmt.Errorf("provider %q: max_instances cannot be negative", name))
		}
		if err := p.validateImage(); err != nil {
			errs = append(errs, fmt.Errorf("provider %q: %w", name, err))
		}
		switch p.Type {
		case "crosvm":
			if p.Crosvm == nil || p.VZ != nil || p.HCS != nil || p.WinSandbox != nil {
				errs = append(errs, fmt.Errorf("provider %q: only crosvm settings are required", name))
				continue
			}
			v := p.Crosvm
			if !v.Experimental {
				errs = append(errs, fmt.Errorf("provider %q: crosvm requires experimental = true during live validation", name))
			}
			paths := []string{v.Root, v.Baseline, v.Kernel, v.Initrd, v.Helper}
			hashes := []string{v.KernelSHA256, v.InitrdSHA256}
			if v.ManagedRuntime {
				if v.Binary != "" || v.BinarySHA256 != "" || v.GfxstreamSHA256 != "" || v.QemuImg != "" {
					errs = append(errs, fmt.Errorf("provider %q: managed_runtime cannot override explicit tools or pins", name))
				}
			} else {
				paths = append(paths, v.Binary, v.QemuImg)
				hashes = append(hashes, v.BinarySHA256, v.GfxstreamSHA256)
			}
			for _, path := range paths {
				if !windowsPath(path) || strings.Contains(path, ",") {
					errs = append(errs, fmt.Errorf("provider %q: crosvm paths must be absolute local Windows paths without option separators", name))
				}
			}
			for _, hash := range hashes {
				if len(hash) != 64 || strings.Trim(hash, "0123456789abcdefABCDEF") != "" {
					errs = append(errs, fmt.Errorf("provider %q: crosvm executable, gfxstream DLL, kernel and initrd must be SHA-256 pinned", name))
				}
			}
			if !nameRE.MatchString(v.User) || !nameRE.MatchString(v.BaselineName) || strings.HasPrefix(v.BaselineName, NamePrefix) || v.CPU < 1 || v.CPU > 1024 || v.MemoryGB < 1 || v.MemoryGB > 1024 {
				errs = append(errs, fmt.Errorf("provider %q: bounded resources, generic baseline name, and guest user are required", name))
			}
			if c.Cache.Enabled && !c.Cache.loopback() {
				errs = append(errs, fmt.Errorf("provider %q: isolated cache requires literal loopback listen and guest_host", name))
			}
		case "hcs":
			if p.HCS == nil || p.VZ != nil || p.Crosvm != nil || p.WinSandbox != nil {
				errs = append(errs, fmt.Errorf("provider %q: only [providers.%s.hcs] is required", name, name))
				continue
			}
			h := p.HCS
			if !h.Experimental {
				errs = append(errs, fmt.Errorf("provider %q: hcs requires experimental = true until live validation is complete", name))
			}
			if !nameRE.MatchString(h.Image) || !nameRE.MatchString(h.GuestName) || len(h.GuestName) > 15 || !guestagent.ValidWindowsUser(h.GuestUser) {
				errs = append(errs, fmt.Errorf("provider %q: hcs needs a VM host image name and the image's guest name (at most 15 characters) and user", name))
			}
			if h.CPU < 1 || h.CPU > 64 || h.MemoryGB < 1 || h.MemoryGB > 256 {
				errs = append(errs, fmt.Errorf("provider %q: hcs requires explicit CPU (1-64) and memory_gb (1-256)", name))
			}
			if !windowsPath(h.RunnerDir) || (h.RunnerArchive != "" && !windowsPath(h.RunnerArchive)) {
				errs = append(errs, fmt.Errorf("provider %q: hcs paths must be absolute local Windows paths", name))
			}
			if (h.RunnerArchive == "") != (h.RunnerSHA256 == "") || (h.RunnerSHA256 != "" && (len(h.RunnerSHA256) != 64 || strings.Trim(h.RunnerSHA256, "0123456789abcdefABCDEF") != "")) {
				errs = append(errs, fmt.Errorf("provider %q: runner_archive requires its SHA-256", name))
			}
			if c.Cache.Enabled && !c.Cache.loopback() {
				errs = append(errs, fmt.Errorf("provider %q: isolated cache requires literal loopback listen and guest_host", name))
			}
		case "winsandbox":
			if p.WinSandbox == nil || p.VZ != nil || p.Crosvm != nil || p.HCS != nil {
				errs = append(errs, fmt.Errorf("provider %q: only [providers.%s.winsandbox] is required", name, name))
				continue
			}
			w := p.WinSandbox
			if !ValidSandboxWindow(w.Window) {
				errs = append(errs, fmt.Errorf("provider %q: winsandbox window must be minimized, hidden or visible", name))
			}
			if !w.Experimental {
				errs = append(errs, fmt.Errorf("provider %q: winsandbox requires experimental = true", name))
			}
			if !w.Trusted {
				errs = append(errs, fmt.Errorf("provider %q: winsandbox requires trusted = true because jobs can reach the host and LAN", name))
			}
			if !windowsPath(w.RunnerArchive) || len(w.RunnerSHA256) != 64 || strings.Trim(w.RunnerSHA256, "0123456789abcdefABCDEF") != "" {
				errs = append(errs, fmt.Errorf("provider %q: winsandbox requires an absolute local runner_archive and runner_sha256", name))
			}
			if w.MemoryGB < 2 || w.MemoryGB > 64 {
				errs = append(errs, fmt.Errorf("provider %q: winsandbox requires memory_gb in 2..64", name))
			}
			warn, limit := w.KernelPoolPercents()
			if warn < 1 || warn > 90 || limit < 1 || limit > 90 || warn >= limit {
				errs = append(errs, fmt.Errorf("provider %q: kernel_pool_warn_percent and kernel_pool_limit_percent must be 0 (default) or 1..90, warn below limit", name))
			}
			if c.Cache.Enabled {
				errs = append(errs, fmt.Errorf("provider %q: the host cache has no Windows Sandbox transport", name))
			}
		case "vz":
			if p.Crosvm != nil {
				errs = append(errs, fmt.Errorf("provider %q: crosvm settings do not belong to vz", name))
			}
			if p.HCS != nil {
				errs = append(errs, fmt.Errorf("provider %q: hcs settings do not belong to vz", name))
			}
			if p.WinSandbox != nil {
				errs = append(errs, fmt.Errorf("provider %q: winsandbox settings do not belong to vz", name))
			}
			if p.VZ == nil {
				errs = append(errs, fmt.Errorf("provider %q: [providers.%s.vz] is required", name, name))
				continue
			}
			if c.Cache.Enabled && !c.Cache.loopback() {
				errs = append(errs, fmt.Errorf("provider %q: isolated cache requires literal loopback listen and guest_host", name))
			}
			if p.VZ.Baseline == "" && p.VZ.RunnerOS() == "darwin" {
				errs = append(errs, fmt.Errorf("provider %q: vz.baseline is required", name))
			}
			switch p.VZ.RunnerOS() {
			case "linux":
				if !strings.HasPrefix(p.VZ.Helper, "/") || strings.ContainsAny(p.VZ.Helper, "\x00\r\n") {
					errs = append(errs, fmt.Errorf("provider %q: Linux runners require an absolute vz.helper path", name))
				}
				if p.VZ.Containers != nil || p.VZ.BootstrapShare != "" || p.VZ.Machine.Display != (Display{}) {
					errs = append(errs, fmt.Errorf("provider %q: Linux runners prohibit companion engines, bootstrap shares and display options", name))
				}
				if p.VZ.CPU < 1 || p.VZ.MemoryGB < 1 {
					errs = append(errs, fmt.Errorf("provider %q: Linux runners require explicit CPU and memory", name))
				}
				if p.VZ.HostVMLimit != 0 || p.VZ.ForeignSlots != 0 {
					errs = append(errs, fmt.Errorf("provider %q: Linux runners prohibit host_vm_limit and foreign_slots", name))
				}
			case "darwin":
				if p.VZ.Helper != "" {
					errs = append(errs, fmt.Errorf("provider %q: vz.helper is only used by Linux runners", name))
				}
			default:
				errs = append(errs, fmt.Errorf("provider %q: vz.guest_os must be darwin or linux", name))
			}
			if strings.HasPrefix(p.VZ.Baseline, NamePrefix) {
				errs = append(errs, fmt.Errorf("provider %q: vz.baseline may not start with %q", name, NamePrefix))
			}
			if p.VZ.RunnerOS() == "darwin" && (p.VZ.HostVMLimit < 1 || p.VZ.ForeignSlots < 0 || p.VZ.ForeignSlots >= p.VZ.HostVMLimit) {
				errs = append(errs, fmt.Errorf("provider %q: need 0 <= foreign_slots < host_vm_limit", name))
			}
			if p.VZ.CPU < 0 || p.VZ.CPU > 1024 || p.VZ.MemoryGB < 0 || p.VZ.MemoryGB > 1024 {
				errs = append(errs, fmt.Errorf("provider %q: vz cpu and memory_gb must be 0 (keep the baseline's) or 1..1024", name))
			}
			if err := p.VZ.Network.Validate(); err != nil {
				errs = append(errs, fmt.Errorf("provider %q: %w", name, err))
			}
			if err := p.VZ.Machine.validate(); err != nil {
				errs = append(errs, fmt.Errorf("provider %q: vz %w", name, err))
			}
			if e := p.VZ.Containers; e != nil {
				if err := e.Machine.validate(); err != nil {
					errs = append(errs, fmt.Errorf("provider %q: containers %w", name, err))
				}
				if e.Machine.Display != (Display{}) {
					errs = append(errs, fmt.Errorf("provider %q: the container engine VM has no display", name))
				}
				if e.Engine != "docker" && e.Engine != "podman" {
					errs = append(errs, fmt.Errorf("provider %q: containers.engine must be docker or podman", name))
				}
				if !nameRE.MatchString(e.Baseline) || strings.HasPrefix(e.Baseline, NamePrefix) || e.Baseline == p.VZ.Baseline {
					errs = append(errs, fmt.Errorf("provider %q: containers.baseline must be a distinct local Linux baseline name without the bivouac- prefix", name))
				}
				if e.CPU < 1 || e.MemoryGB < 1 || p.VZ.CPU < 1 || p.VZ.MemoryGB < 1 || e.CPU > 1024 || e.MemoryGB > 1024 || p.VZ.CPU > 1024 || p.VZ.MemoryGB > 1024 {
					errs = append(errs, fmt.Errorf("provider %q: container pairs require explicit CPU and memory in 1..1024 for both guests", name))
				}
				if !strings.HasPrefix(e.Helper, "/") || strings.ContainsAny(e.Helper, "\x00\r\n") {
					errs = append(errs, fmt.Errorf("provider %q: containers.helper must be an absolute Linux/arm64 binary path", name))
				}
				if c.Cache.Enabled || p.VZ.BootstrapShare != "" {
					errs = append(errs, fmt.Errorf("provider %q: isolated containers prohibit the host cache and bootstrap shares", name))
				}
			}
		case "":
			errs = append(errs, fmt.Errorf("provider %q: type is required", name))
		default:
			errs = append(errs, fmt.Errorf("provider %q: unsupported type %q", name, p.Type))
		}
	}
	errs = append(errs, c.validateAcrossProviders(names)...)
	return errors.Join(errs...)
}

// validateAcrossProviders checks rules that span provider entries.
func (c *Config) validateAcrossProviders(names []string) []error {
	var errs []error
	// Guest names are bivouac-<provider>-<id>; a provider named "a" would
	// otherwise match every "a-b" guest in its prefix filters.
	for _, a := range names {
		for _, b := range names {
			if strings.HasPrefix(b, a+"-") {
				errs = append(errs, fmt.Errorf("providers %q and %q: one name is a prefix of the other followed by '-'", a, b))
			}
		}
	}
	if c.GitHub.Demand == DemandScaleSet {
		seen := map[string]string{}
		for _, name := range names {
			key := strings.ToLower(c.Providers[name].ScaleSet)
			if key == "" {
				continue
			}
			if other, dup := seen[key]; dup {
				errs = append(errs, fmt.Errorf("providers %q and %q: scaleset names must be unique (case-insensitive)", other, name))
			}
			seen[key] = name
		}
	}
	// DNS agreement covers every vz provider; slot agreement covers Darwin only.
	firstDNS, firstDarwin := "", ""
	for _, name := range names {
		t := c.Providers[name].VZ
		if c.Providers[name].Type != "vz" || t == nil {
			continue
		}
		if firstDNS == "" {
			firstDNS = name
		} else if !sameDNSServers(c.Providers[firstDNS].VZ.Network.DNSServers, t.Network.DNSServers) {
			errs = append(errs, errors.New("vz providers must use the same network.dns_servers for shared cache egress"))
		}
		if t.RunnerOS() != "darwin" {
			continue
		}
		if firstDarwin == "" {
			firstDarwin = name
			continue
		}
		if f := c.Providers[firstDarwin].VZ; f.HostVMLimit != t.HostVMLimit || f.ForeignSlots != t.ForeignSlots {
			errs = append(errs, fmt.Errorf("providers %q and %q: vz host_vm_limit and foreign_slots describe the host and must match", firstDarwin, name))
		}
	}
	return errs
}

func windowsPath(path string) bool {
	return len(path) > 3 && ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) && path[1] == ':' && (path[2] == '\\' || path[2] == '/') && !strings.ContainsAny(path, "\x00\r\n") && !strings.Contains(path, "..")
}

// ScaleSetLabelNames returns the scale set name followed by its extra labels.
func (p Provider) ScaleSetLabelNames() []string {
	return append([]string{p.ScaleSet}, p.ScaleSetLabels...)
}

// ProviderNames returns provider names in a stable order.
func (c *Config) ProviderNames() []string {
	names := make([]string, 0, len(c.Providers))
	for name := range c.Providers {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// Example is a starting config for `bivouac config example`.
const Example = `# bivouac config. No secrets here: private_key_secret names a credential-store item.

[github]
url = "https://github.com/example-org"
app_client_id = "Iv1.0123456789abcdef"
app_installation_id = 12345678
private_key_secret = "github-app-key"
demand = "scaleset"          # or "jit"
runner_group = "default"

[budget]
max_instances = 1            # host-wide
max_pending_cleanup = 2      # pause new guests at this deregistration backlog
reserve_cpu = 2
reserve_memory_gb = 8
job_timeout = "2h"
idle_timeout = "10m"
ready_timeout = "3m"
sweep_idle_timeout = "90s"   # a sweep runner that finds no queued job retires after this

[providers.macos]
type = "vz"
scaleset = "bivouac-macos-experimental"
# scaleset_labels = ["bivouac-experimental"]  # extra scale set labels for runs-on arrays
labels = ["self-hosted", "macOS", "ARM64", "bivouac-experimental"]  # jit demand only
max_instances = 1
idle_pool = 1               # jit demand only; kept warm while on

# macOS runners use a rootless public-only network with DHCP/DNS.
# No host privilege setup or NAT fallback is required.
[providers.macos.vz]
baseline = "ci-macos"
cpu = 6
memory_gb = 8
host_vm_limit = 2
foreign_slots = 1            # leave one macOS guest slot for Tartelet during validation

# [providers.macos.vz.network]
# dns_servers = []           # primary resolvers from /etc/resolv.conf; IPv4 overrides
# memory_mb = 1024           # TCP buffer sizing target, not a process RSS cap
# max_flows = 4096
# tcp_idle_timeout = "24h"
# udp_idle_timeout = "60s"
# mtu = 16384                # 1500..65535 (non-1500 needs macOS 13+); independent of memory_mb
# [cache]
# max_connections = 256      # per-VM endpoint
# enabled = false            # default on, with release_proxy and store_uploads
# max_gb = 20

# Optional auto-pause while the host is in interactive use (macOS and Windows).
# [presence]
# enabled = true
# idle_after = "10m"         # 0s = lock-only
# resume_on_lock = true
# lock_grace = "30s"
# on_active = "drain"        # "drain" (finish active job) or "stop" (cancel immediately)

# Optional typed machine options; omitted values keep the baseline's.
# [providers.macos.vz.machine]
# display = { width = 1920, height = 1080, ppi = 144 }
# disk_sync = "full"         # default "none": guests are deleted after one job
# nested_virtualization = true  # Linux guests on M3 or newer; also [providers.macos.vz.containers.machine]

# CI profile for "bivouac image build" (vz providers). Omitted, every group is off.
# macOS groups: siri, spotlight, widgets, media, personal, updates, telemetry,
# crash_dialogs, time_machine, xprotect_scan, sleep.
# Linux groups: updates, snap, telemetry, indexing, firmware, maintenance, hardware.
# [providers.macos.image]
# keep = ["spotlight"]                         # groups to leave on
# disable_services = ["user/com.example.agent"] # macOS user/<label> or system/<label>; Linux system/<unit>
# enable_services = ["user/com.apple.BiomeAgent"]
# settle_timeout = "15m"                       # macOS: per boot, waiting for the guest to go idle
`

func (c Cache) loopback() bool {
	host, _, err := net.SplitHostPort(c.Listen)
	return err == nil && host == "127.0.0.1" && c.GuestHost == "127.0.0.1"
}
