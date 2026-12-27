//go:build windows && amd64

package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
)

// Only supplied flags are recorded. Omission prompts in the wizard, while
// --flag=false explicitly declines even when the interactive default is yes.
type wizard struct {
	in    *bufio.Scanner
	out   io.Writer
	flags map[string]string
}

func parseWizard(args []string, in io.Reader, out io.Writer) (wizard, error) {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	help := func() {
		fs.SetOutput(out)
		_, _ = fmt.Fprint(out, `bivouac setup [options]

Press Enter for the value in brackets. Supply flags to skip individual questions.
For a prepared PC with trusted jobs, save locally with

  bivouac setup --non-interactive --pool pool.toml --trust-sandbox --download-runner --linux bivouac-linux.json --ssh-key PATH --app-key-file FILE --save

Use --enroll to join the pool, then add --start-at-login and --accept-jobs
to run unattended after sign-in. Use file paths only. Never paste key material.

`)
		fs.PrintDefaults()
	}
	fs.Bool("plan", false, "preview sizing and prerequisites without changing the host")
	fs.Bool("check-sandbox", false, "test an offline Sandbox without Linux assets or credentials")
	fs.String("export-pool", "", "export shared settings to a new file")
	fs.String("export-linux", "", "write a portable manifest in a prepared Linux directory")
	fs.Bool("non-interactive", false, "never prompt or elevate. Prepare Windows features and services first")
	fs.String("pool", "", "trusted pool file from a configured host")
	fs.String("windows", "", "Windows backend (sandbox for trusted jobs by default, hcs for a prepared image)")
	fs.Bool("trust-sandbox", false, "confirm every Windows job is trusted to reach this PC and LAN")
	fs.Bool("download-runner", false, "allow a missing pinned Windows runner ZIP to be downloaded and verified")
	fs.String("windows-image", "", "HCS image name if the VM host has multiple images")
	fs.Bool("start-vmhost", false, "start an already installed HCS VM host if stopped")
	fs.String("linux", "", "trusted bivouac-linux.json or prepared Crosvm options file")
	fs.String("linux-helper", "", "Linux guest helper file for prepared options (default packaged helper)")
	fs.String("linux-user", "", "Linux guest account for prepared options (default ciuser)")
	fs.String("ssh-key", "", "absolute path to the dedicated Linux guest SSH key")
	fs.String("app-key-file", "", "GitHub App PEM file to import into Windows Credential Manager")
	fs.Bool("save", false, "save a new local configuration and App credential with CI off")
	fs.Bool("enroll", false, "create or verify both GitHub scale sets")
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
	for name, value := range w.flags {
		if strings.TrimSpace(value) == "" {
			return wizard{}, fmt.Errorf("--%s needs a value", name)
		}
		if (name == "export-pool" || name == "export-linux") && len(w.flags) > 1 {
			return wizard{}, errUsage
		}
		if w.on("check-sandbox") && !slices.Contains([]string{"check-sandbox", "download-runner", "non-interactive"}, name) {
			return wizard{}, errUsage
		}
		if w.on("plan") && !slices.Contains([]string{"plan", "windows", "pool", "non-interactive"}, name) {
			return wizard{}, errUsage
		}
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

func (w wizard) on(name string) bool { return w.flags[name] == "true" }

func (w wizard) validate(sandbox, saved bool) error {
	if err := w.checkLinuxFlags(w.flags["linux"]); err != nil {
		return err
	}
	if sandbox && (w.flags["windows-image"] != "" || w.on("start-vmhost")) {
		return errors.New("--windows-image and --start-vmhost require --windows hcs")
	}
	if !sandbox && (w.on("trust-sandbox") || w.on("download-runner")) {
		return errors.New("--trust-sandbox and --download-runner require Windows Sandbox")
	}
	if saved {
		for _, name := range []string{"linux", "linux-user", "linux-helper", "ssh-key", "windows-image", "app-key-file"} {
			if w.flags[name] != "" {
				return fmt.Errorf("cannot replace --%s when resuming a saved setup. Omit the first-install inputs", name)
			}
		}
	}
	if !w.on("non-interactive") {
		return nil
	}
	var missing []string
	if !saved {
		for _, name := range []string{"pool", "linux", "ssh-key", "app-key-file"} {
			if w.flags[name] == "" {
				missing = append(missing, "--"+name)
			}
		}
		if !w.on("save") {
			missing = append(missing, "--save")
		}
		if w.flags["linux"] != "" && !strings.EqualFold(filepath.Base(w.flags["linux"]), portableLinuxFile) && bundledLinuxHelperSHA256 == "" && w.flags["linux-helper"] == "" {
			missing = append(missing, "--linux-helper")
		}
	}
	if sandbox && !w.on("trust-sandbox") {
		missing = append(missing, "--trust-sandbox")
	}
	if len(missing) > 0 {
		return fmt.Errorf("non-interactive setup requires %s. See bivouac setup --help", strings.Join(missing, ", "))
	}
	return nil
}

func (w wizard) backend() (string, error) {
	if value := w.flags["windows"]; value != "" || w.on("non-interactive") || w.on("plan") || w.on("check-sandbox") {
		return value, nil
	}
	if _, err := fmt.Fprint(w.out, `Choose how to run Windows jobs

  1  Sandbox (recommended for trusted jobs)
     Quickest setup. No Windows image or VM host service to maintain.
     Stay signed in. Repeated launches consume kernel memory until reboot.
     Jobs can reach this PC and LAN. Shared caching is off for both guests.

  2  HCS (prepared Windows VM)
     Choose this for guarded networking, shared caching or preinstalled tools.
     Requires a prepared image, more disk space and a VM host service.

Both share one slot with Linux. Press Enter for the option in brackets.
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

func (w wizard) value(name, prompt, fallback string) (string, error) {
	if v := w.flags[name]; v != "" {
		return v, nil
	}
	if w.on("non-interactive") {
		if fallback != "" {
			return fallback, nil
		}
		return "", fmt.Errorf("supply --%s for non-interactive setup", name)
	}
	return w.ask(prompt+" (--"+name+")", fallback)
}

func (w wizard) confirm(name, prompt string, defaultYes bool) (bool, error) {
	if _, set := w.flags[name]; set || w.on("non-interactive") {
		return w.on(name), nil
	}
	choices := "y/N"
	if defaultYes {
		choices = "Y/n"
	}
	for {
		if _, err := fmt.Fprintf(w.out, "%s [%s]> ", prompt, choices); err != nil {
			return false, err
		}
		if w.in == nil || !w.in.Scan() {
			if w.in != nil && w.in.Err() != nil {
				return false, errors.New("cannot read setup answer")
			}
			return false, nil
		}
		switch strings.ToLower(strings.TrimSpace(w.in.Text())) {
		case "":
			return defaultYes, nil
		case "y", "yes":
			return true, nil
		case "n", "no":
			return false, nil
		}
		if _, err := fmt.Fprintln(w.out, "Enter yes or no."); err != nil {
			return false, err
		}
	}
}

func (w wizard) checkLinuxFlags(path string) error {
	if strings.EqualFold(filepath.Base(path), portableLinuxFile) && (w.flags["linux-user"] != "" || w.flags["linux-helper"] != "") {
		return errors.New("bivouac-linux.json already specifies the helper and guest account. Omit --linux-helper and --linux-user")
	}
	return nil
}
