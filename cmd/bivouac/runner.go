package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"strings"

	"github.com/GomerPiles/bivouac/internal/config"
	"github.com/GomerPiles/bivouac/internal/control"
	"github.com/GomerPiles/bivouac/internal/github"
	"github.com/GomerPiles/bivouac/internal/runner"
)

const runnerHelp = `usage: bivouac runner <command> [--provider NAME]

  status       show local runner versions and update health
  update       request a check from the active manager or check locally
  pin VERSION  select a specific stable version, for example 2.339.1
  unpin        resume automatic updates and check for a stable release
  rollback     pin the previous verified local version

Applies to all configured providers unless --provider NAME is given.
Changes affect new guests only. Status and rollback work offline.
`

func (e env) runnerStores(cfg *config.Config) map[string]*runner.Store {
	u, err := url.Parse(cfg.GitHub.URL)
	if err != nil || u.Scheme != "https" || u.Host != "github.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil
	}
	root, err := filepath.Abs(e.layout.State)
	if err != nil {
		return nil
	}
	stores := make(map[string]*runner.Store)
	for name, p := range cfg.Providers {
		var target runner.Target
		switch p.Type {
		case "hcs", "winsandbox":
			target = "win-x64"
		case "crosvm":
			target = "linux-x64"
		case "vz":
			switch p.ImageOS() {
			case "darwin":
				target = "osx-arm64"
			case "linux":
				target = "linux-arm64"
			default:
				continue
			}
		default:
			continue
		}
		stores[name] = &runner.Store{Dir: filepath.Join(root, "runners", name+"-"+string(target)), Target: target}
	}
	return stores
}

func runnerSource(cfg *config.Config, auth github.AppAuth, jit github.JITRunners) (runner.Source, error) {
	client, ok := jit.(*github.JITClient)
	if !ok {
		var err error
		client, err = github.NewJITClient(cfg.GitHub.URL, auth, version())
		if err != nil {
			return runner.Source{}, err
		}
	}
	return runner.Source{Retirement: client}, nil
}

func runnerArgs(args []string) (provider, pin string, err error) {
	if len(args) == 0 {
		return "", "", errors.New("expected a runner command, see bivouac runner --help")
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "status", "update", "rollback":
	case "unpin":
		pin = "auto"
	case "pin":
		// Accept the version on either side of --provider.
		if len(rest) != 0 && !strings.HasPrefix(rest[0], "-") {
			pin, rest = rest[0], rest[1:]
			if !runner.ValidVersion(pin) {
				return "", "", errors.New("pin requires a stable runner version such as 2.339.1")
			}
		}
	default:
		return "", "", errors.New("unknown runner command, see bivouac runner --help")
	}
	fs := flag.NewFlagSet("runner", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Func("provider", "apply to one provider", func(name string) error {
		if name == "" || provider != "" {
			return errors.New("expected one provider name")
		}
		provider = name
		return nil
	})
	if err := fs.Parse(rest); err != nil {
		return "", "", errors.New("invalid runner flag, see bivouac runner --help")
	}
	if cmd == "pin" && pin == "" {
		if fs.NArg() != 1 || !runner.ValidVersion(fs.Arg(0)) {
			return "", "", errors.New("pin requires a stable runner version such as 2.339.1")
		}
		pin = fs.Arg(0)
	} else if fs.NArg() != 0 {
		return "", "", errors.New("unexpected runner argument, see bivouac runner --help")
	}
	return provider, pin, nil
}

func (e env) runnerCmd(ctx context.Context, args []string, out io.Writer) error {
	if len(args) > 0 && (args[len(args)-1] == "--help" || args[len(args)-1] == "-h") {
		_, err := io.WriteString(out, runnerHelp)
		return err
	}
	name, pin, err := runnerArgs(args)
	if err != nil {
		return err
	}
	cfg, err := e.loadConfig("")
	if err != nil {
		return err
	}
	stores := e.runnerStores(cfg)
	if len(stores) == 0 {
		return errors.New("runner updates require a GitHub.com provider")
	}
	if name != "" && stores[name] == nil {
		return fmt.Errorf("no runner provider %q", name)
	}
	cmd := args[0]
	var source runner.Source
	mode, _ := e.files.ReadMode()
	queue := cmd == "update" && mode == control.ModeOn && e.files.Alive()
	if !queue && cmd != "status" && cmd != "rollback" {
		auth, err := githubAuth(ctx, cfg)
		if err == nil {
			defer clear(auth.PrivateKeyPEM)
			source, err = runnerSource(cfg, auth, nil)
		}
		if err != nil {
			return errors.New("cannot check runner eligibility. Unlock the credential store or run bivouac runner update with the manager on")
		}
	}
	if cmd != "status" {
		source = source.Cycle()
		defer func() { _, _ = e.files.Wake() }()
	}
	var failures []error
	for _, n := range cfg.ProviderNames() {
		store := stores[n]
		if store == nil || (name != "" && n != name) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		var opErr error
		switch cmd {
		case "rollback":
			opErr = store.Rollback()
		case "update":
			if queue {
				opErr = store.RequestUpdate()
			} else {
				opErr = store.CheckNow(ctx, source)
			}
		case "pin", "unpin":
			opErr = store.Refresh(ctx, source, pin)
		}
		if opErr != nil {
			failures = append(failures, fmt.Errorf("runner %s: %w", n, opErr))
			continue
		}
		if err := printRunnerStatus(out, n, store); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func printRunnerStatus(out io.Writer, name string, store *runner.Store) error {
	status, err := store.Status()
	if err != nil {
		return fmt.Errorf("runner %s: %w", name, err)
	}
	_, err = fmt.Fprintf(out, "runner %s: %s\n", name, status)
	return err
}
