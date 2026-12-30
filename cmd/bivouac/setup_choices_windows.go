//go:build windows && amd64

package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/setup"
)

func parseWizard(args []string, in io.Reader, out io.Writer) (wizard, error) {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	help := func() {
		fs.SetOutput(out)
		_, _ = fmt.Fprint(out, `bivouac setup [options]

Press Enter for the value in brackets. Supply flags to skip individual questions.
For trusted jobs using the Windows release ZIP, save locally with

  bivouac setup --non-interactive --pool pool.toml --trust-sandbox --download-runner --linux ubuntu --app-key-file FILE --save

Use --enroll to join the pool, then add --start-at-login and --accept-jobs
to run unattended after sign-in. Use file paths only. Never paste key material.

`)
		fs.PrintDefaults()
	}
	fs.String("runners", "", "runner operating systems: windows, linux or both (default)")
	fs.Bool("auto-pause", false, "pause new jobs while using this PC and let active jobs finish")
	fs.Bool("plan", false, "preview sizing and prerequisites without changing the host")
	fs.Bool("check-runtime", false, "verify the release companions and bundled Linux runtime offline")
	fs.Bool("check-sandbox", false, "test an offline Sandbox without Linux assets or credentials")
	fs.Bool("check-linux", false, "prepare and test Linux without pool credentials or enrollment")
	fs.Bool("prepare-linux", false, "with --pack-linux, prepare a copy of the configured credential-free generic disk while CI is off")
	fs.String("pack-linux", "", "create a private Linux ZIP from a configured host and print its SHA-256")
	fs.String("export-pool", "", "export shared settings to a new file. Combine with --pack-linux to pin its ZIP")
	fs.String("export-linux", "", "write a portable manifest in a prepared Linux directory")
	fs.Bool("non-interactive", false, "never prompt or elevate. Prepare Windows features and services first")
	fs.String("pool", "", "trusted pool file from a configured host")
	fs.String("windows", "", "Windows backend (sandbox for trusted jobs by default, hcs for a prepared image)")
	fs.Bool("trust-sandbox", false, "confirm every Windows job is trusted to reach this PC and LAN")
	fs.String("sandbox-window", "", "Sandbox desktop window (minimized by default, hidden or visible)")
	fs.Bool("download-runner", false, "allow a missing pinned Windows runner ZIP to be downloaded and verified")
	fs.String("windows-image", "", "HCS image name if the VM host has multiple images")
	fs.String("hcs-image-dir", "", "protected HCS factory output directory for a new VM host")
	fs.Bool("start-vmhost", false, "start an already installed HCS VM host if stopped")
	fs.String("linux", "", "ubuntu (stock 24.04 LTS), trusted Linux ZIP, HTTPS URL, bivouac-linux.json or prepared options")
	fs.String("linux-sha256", "", "trusted SHA-256 from --pack-linux for a local or downloaded ZIP")
	fs.String("linux-cloud", "", "custom Ubuntu 24.04 amd64 cloud image JSON with pinned QCOW2 disk, kernel and initrd")
	fs.String("linux-runtime", "", "trusted local Crosvm and qemu-img directory if omitted from the download")
	fs.String("runtime-sha256", "", "trusted runtime directory digest for --linux-runtime")
	fs.String("linux-source", "", "build a fresh image from trusted native Crosvm options and a bootable generic source")
	fs.String("linux-helper", "", "Linux guest helper file for native or prepared options (default packaged helper)")
	fs.String("linux-user", "", "Linux guest account for native or prepared options (default ciuser)")
	fs.String("ssh-key", "", "absolute path to the dedicated Linux guest SSH key")
	fs.String("app-key-file", "", "GitHub App PEM file to import into Windows Credential Manager")
	fs.Bool("save", false, "save a new local configuration and App credential with CI off")
	fs.Bool("enroll", false, "create or verify the selected GitHub scale sets")
	fs.Bool("start-at-login", false, "install login startup after --enroll")
	fs.Bool("accept-jobs", false, "enable CI now and at future logins after --start-at-login")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			help()
			return wizard{}, err
		}
		// A malformed flag may contain private input. Never echo its value.
		return wizard{}, errors.New("invalid setup option or value. See bivouac setup --help")
	}
	w := wizard{out: out, flags: make(map[string]string)}
	fs.Visit(func(f *flag.Flag) { w.flags[f.Name] = f.Value.String() })
	if fs.NArg() != 0 {
		return wizard{}, errUsage
	}
	if w.on("check-runtime") && len(w.flags) != 1 {
		return wizard{}, errors.New("--check-runtime takes no other options")
	}
	packing := w.flags["pack-linux"] != ""
	if w.on("prepare-linux") && !packing {
		return wizard{}, errors.New("--prepare-linux requires --pack-linux")
	}

	for name, value := range w.flags {
		if strings.TrimSpace(value) == "" {
			return wizard{}, fmt.Errorf("--%s needs a value", name)
		}
		if packing && !slices.Contains([]string{"pack-linux", "prepare-linux", "export-pool"}, name) || !packing && (name == "export-pool" || name == "export-linux") && len(w.flags) > 1 {
			return wizard{}, errUsage
		}
		if w.on("check-sandbox") && !slices.Contains([]string{"check-sandbox", "download-runner", "non-interactive", "sandbox-window"}, name) {
			return wizard{}, errUsage
		}
		if w.on("check-linux") && !slices.Contains([]string{"check-linux", "linux", "linux-cloud", "linux-runtime", "runtime-sha256", "linux-source", "linux-user", "linux-helper", "linux-sha256", "ssh-key", "non-interactive"}, name) {
			return wizard{}, errUsage
		}
		if w.on("plan") && !slices.Contains([]string{"plan", "runners", "windows", "pool", "non-interactive", "hcs-image-dir"}, name) {
			return wizard{}, errUsage
		}
	}
	if mode := w.flags["sandbox-window"]; mode != "" && !config.ValidSandboxWindow(mode) {
		return wizard{}, errors.New("--sandbox-window must be minimized, hidden or visible")
	}
	if w.flags["hcs-image-dir"] != "" {
		if w.flags["windows-image"] != "" {
			return wizard{}, errors.New("choose --hcs-image-dir for first installation or --windows-image for a running VM host")
		}
		if w.flags["windows"] == "sandbox" || w.on("non-interactive") && !w.on("plan") {
			return wizard{}, errors.New("--hcs-image-dir requires an interactive HCS installation or --plan")
		}
		if w.flags["windows"] == "" {
			w.flags["windows"] = "hcs"
		}
	}
	if w.flags["linux-cloud"] != "" || w.flags["linux-runtime"] != "" || w.flags["runtime-sha256"] != "" {
		if w.flags["linux"] != "" && !strings.EqualFold(w.flags["linux"], "ubuntu") {
			return wizard{}, errors.New("cloud image and runtime flags require --linux ubuntu")
		}
		w.flags["linux"] = "ubuntu"
	}
	if w.flags["linux-source"] != "" && (w.flags["linux"] != "" || w.flags["linux-sha256"] != "") {
		return wizard{}, errors.New("choose either --linux-source for a build or --linux for a prepared image")
	}
	if w.on("accept-jobs") && !w.on("start-at-login") {
		return wizard{}, errors.New("--accept-jobs requires --start-at-login and --enroll")
	}
	if w.on("start-at-login") && !w.on("enroll") {
		return wizard{}, errors.New("--start-at-login requires --enroll")
	}
	if !w.on("non-interactive") && in != nil {
		w.in = bufio.NewScanner(in)
	}
	return w, nil
}

func (w wizard) guests(saved *config.Config) (setup.WindowsGuests, error) {
	var g setup.WindowsGuests
	// A read-only preview also works on manually named providers.
	if w.on("plan") && saved != nil {
		providers := map[string]config.Provider{}
		for _, p := range saved.Providers {
			name := "windows"
			if p.Crosvm != nil {
				name = "linux"
			}
			if _, ok := providers[name]; ok {
				return g, errors.New("setup supports one provider per OS. Use bivouac doctor to inspect this home")
			}
			providers[name] = p
		}
		saved = &config.Config{Providers: providers}
	}
	choice := strings.ToLower(w.flags["runners"])
	switch {
	case w.on("check-linux"):
		choice = "linux"
	case w.on("check-sandbox"):
		choice = "windows"
	case saved != nil:
		_, win := saved.Providers["windows"]
		linux := saved.Providers["linux"].Crosvm != nil
		if !win && !linux {
			return g, errors.New("no Windows setup providers in this home")
		}
		current := "both"
		if !win {
			current = "linux"
		} else if !linux {
			current = "windows"
		}
		if choice != "" && choice != current {
			return g, errors.New("--runners differs from the saved setup. Omit it to resume")
		}
		choice = current
	case choice == "" && !w.on("non-interactive") && !w.on("plan"):
		_, _ = fmt.Fprintln(w.out, "Choose the jobs this PC will accept. Windows and Linux share one job slot.")
		for {
			input, err := w.ask("Runner operating systems (windows, linux or both)", "both")
			if err != nil {
				return g, err
			}
			choice = strings.ToLower(input)
			if choice == "windows" || choice == "linux" || choice == "both" {
				break
			}
		}
	case choice == "":
		choice = "both"
	}
	if choice != "windows" && choice != "linux" && choice != "both" {
		return g, errors.New("--runners must be windows, linux or both")
	}
	g.Linux = choice != "windows"
	for _, name := range slices.Sorted(maps.Keys(w.flags)) {
		switch name {
		case "windows", "windows-image", "hcs-image-dir", "start-vmhost", "trust-sandbox", "sandbox-window", "download-runner":
			if choice == "linux" {
				return g, fmt.Errorf("--%s requires Windows runners", name)
			}
		case "linux", "linux-cloud", "linux-runtime", "runtime-sha256", "linux-source", "linux-sha256", "linux-user", "linux-helper", "ssh-key":
			if !g.Linux {
				return g, fmt.Errorf("--%s requires Linux runners", name)
			}
		}
	}
	if saved != nil {
		if g.Linux && saved.Providers["linux"].Crosvm == nil {
			return g, errors.New("this home has no Linux runner")
		}
		if choice != "linux" && saved.Providers["windows"].WinSandbox == nil && saved.Providers["windows"].HCS == nil {
			return g, errors.New("this home has no Windows runner")
		}
	}
	if choice != "linux" {
		backend := w.flags["windows"]
		if saved == nil {
			var err error
			backend, err = w.backend()
			if err != nil {
				return g, err
			}
		}
		sandbox, err := sandboxSelected(backend, saved)
		if err != nil {
			return g, err
		}
		g.Windows = "hcs"
		if sandbox {
			g.Windows = "sandbox"
		}
	}
	return g, nil
}

func (w wizard) validate(guests setup.WindowsGuests, saved bool) error {
	sandbox := guests.Windows == "sandbox"
	if err := w.checkLinuxFlags(w.flags["linux"]); err != nil {
		return err
	}
	if sandbox && (w.flags["windows-image"] != "" || w.on("start-vmhost")) {
		return errors.New("--windows-image and --start-vmhost require --windows hcs")
	}
	if !sandbox && (w.on("trust-sandbox") || w.on("download-runner") || w.flags["sandbox-window"] != "") {
		return errors.New("--trust-sandbox, --download-runner and --sandbox-window require Windows Sandbox")
	}
	if saved {
		if _, set := w.flags["auto-pause"]; set {
			return errors.New("omit --auto-pause when resuming a saved setup")
		}
		if w.flags["sandbox-window"] != "" {
			return errors.New("to change the saved Sandbox window, edit window under [providers.windows.winsandbox] and restart Bivouac")
		}
		for _, name := range []string{"linux", "linux-cloud", "linux-runtime", "runtime-sha256", "linux-source", "linux-sha256", "linux-user", "linux-helper", "ssh-key", "windows-image", "app-key-file", "hcs-image-dir"} {
			if w.flags[name] != "" {
				return fmt.Errorf("cannot replace --%s when resuming a saved setup. Omit the first-install inputs", name)
			}
		}
	}
	if !w.on("non-interactive") {
		return nil
	}
	var missing []string
	if !saved && !w.on("check-linux") {
		for _, name := range []string{"pool", "app-key-file"} {
			if w.flags[name] == "" {
				missing = append(missing, "--"+name)
			}
		}
		if !w.on("save") {
			missing = append(missing, "--save")
		}
	}
	if !saved && guests.Linux {
		source, path := w.flags["linux-source"], w.flags["linux"]
		if path == "" && source == "" {
			missing = append(missing, "--linux or --linux-source")
		}
		if strings.EqualFold(path, "ubuntu") {
			if w.flags["linux-runtime"] == "" && bundledCrosvmSHA256 == "" {
				missing = append(missing, "--linux-runtime")
			}
			if w.flags["linux-runtime"] != "" && w.flags["runtime-sha256"] == "" {
				missing = append(missing, "--runtime-sha256")
			}
		} else if w.flags["ssh-key"] == "" {
			missing = append(missing, "--ssh-key")
		}
		if linuxZIP(path) && w.flags["linux-sha256"] == "" {
			missing = append(missing, "--linux-sha256")
		}
		if (source != "" || path != "" && !portableLinux(path)) && bundledLinuxHelperSHA256 == "" && w.flags["linux-helper"] == "" {
			missing = append(missing, "--linux-helper")
		}
	}
	if sandbox && !w.on("check-linux") && !w.on("trust-sandbox") {
		missing = append(missing, "--trust-sandbox")
	}
	if len(missing) > 0 {
		return fmt.Errorf("non-interactive setup requires %s. See bivouac setup --help", strings.Join(missing, ", "))
	}
	return nil
}

func (w wizard) backend() (string, error) {
	if value := w.flags["windows"]; value != "" || w.on("non-interactive") || w.on("plan") || w.on("check-sandbox") || w.on("check-linux") {
		return value, nil
	}
	if _, err := fmt.Fprint(w.out, `Choose how to run Windows jobs

  1  Sandbox (recommended for trusted jobs)
     Quickest setup. No Windows image or VM host service to maintain.
     Stay signed in. Repeated launches consume kernel memory until reboot.
     Jobs can reach this PC and LAN. Shared caching is off for this home.

  2  HCS (recommended for dedicated CI and jobs that need stronger isolation)
     Guarded networking, shared caching and a controlled Windows image.
     HCS is the isolation option to evaluate for untrusted Windows code.
     Today all backends require trusted jobs, including HCS and Linux.
     Requires a prepared image, more disk space and a VM host service.

Press Enter for the option in brackets.
`); err != nil {
		return "", err
	}
	for {
		v, err := w.ask("Windows backend (1 or 2, --windows)", "sandbox")
		if err != nil {
			return "", err
		}
		switch strings.ToLower(v) {
		case "1", "sandbox":
			return "sandbox", nil
		case "2", "hcs":
			return "hcs", nil
		}
		if _, err := fmt.Fprintln(w.out, "Choose 1 (sandbox) or 2 (hcs)."); err != nil {
			return "", err
		}
	}
}

func (w wizard) checkLinuxFlags(path string) error {
	if strings.EqualFold(path, "ubuntu") {
		if w.flags["ssh-key"] != "" || w.flags["linux-user"] != "" {
			return errors.New("stock Ubuntu creates a dedicated guest account and local SSH key. Omit --ssh-key and --linux-user")
		}
		if w.flags["runtime-sha256"] != "" && w.flags["linux-runtime"] == "" {
			return errors.New("--runtime-sha256 requires --linux-runtime")
		}
	}
	if path != "" && !linuxZIP(path) && w.flags["linux-sha256"] != "" {
		return errors.New("--linux-sha256 requires a Linux ZIP or HTTPS URL")
	}
	if portableLinux(path) && (w.flags["linux-user"] != "" || w.flags["linux-helper"] != "") {
		return errors.New("the Linux bundle specifies the helper and guest account. Omit --linux-helper and --linux-user")
	}
	return nil
}

func linuxZIP(path string) bool {
	return strings.EqualFold(filepath.Ext(path), ".zip") || strings.Contains(path, "://")
}

func portableLinux(path string) bool {
	return linuxZIP(path) || strings.EqualFold(filepath.Base(path), portableLinuxFile)
}
