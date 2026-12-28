package wsb

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/GomerPiles/bivouac/internal/command"
)

const (
	testID      = "6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b"
	otherID     = "0e1d2c3b-4a59-4867-8766-554433221100"
	testBinary  = `C:\fake\wsb.exe`
	listOne     = `{"WindowsSandboxEnvironments": [{"Id": "` + testID + `"}]}`
	listNone    = `{"WindowsSandboxEnvironments": []}`
	privateText = "synthetic-private-output"
)

type fakeRunner struct {
	calls [][]string
	reply func(args []string) (string, error)
}

func (f *fakeRunner) Output(_ context.Context, binary string, args []string) ([]byte, error) {
	f.calls = append(f.calls, append([]string{binary}, args...))
	out, err := f.reply(args)
	if err != nil {
		return nil, err
	}
	return []byte(out), nil
}

func newFake(reply func(args []string) (string, error)) (*Client, *fakeRunner) {
	runner := &fakeRunner{reply: reply}
	return &Client{Binary: testBinary, Commands: runner, stopConfirm: 20 * time.Millisecond, stopPoll: time.Millisecond}, runner
}

func fixed(out string, err error) func([]string) (string, error) {
	return func([]string) (string, error) { return out, err }
}

func TestClientArgv(t *testing.T) {
	config := Config{Networking: Disable, MappedFolders: []MappedFolder{{HostFolder: `C:\in`, SandboxFolder: `C:\inbox`, ReadOnly: true}}}
	document, err := config.XML()
	if err != nil {
		t.Fatal(err)
	}
	upper := strings.ToUpper(testID)
	for name, tc := range map[string]struct {
		call  func(*Client) error
		reply func([]string) (string, error)
		want  [][]string
	}{
		"version": {
			call: func(c *Client) error {
				v, err := c.Version(context.Background())
				return check(err, v == Version{0, 8, 114, 0})
			},
			reply: fixed("0.8.114.0\r\n", nil),
			want:  [][]string{{"--version"}},
		},
		"start": {
			call:  func(c *Client) error { return c.Start(context.Background(), upper, config) },
			reply: fixed(`{"Id": "`+testID+`"}`, nil),
			want:  [][]string{{"start", "--raw", "--id", testID, "--config", document}},
		},
		"list": {
			call: func(c *Client) error {
				ids, err := c.List(context.Background())
				return check(err, slices.Equal(ids, []string{testID}))
			},
			reply: fixed(listOne, nil),
			want:  [][]string{{"list", "--raw"}},
		},
		"exec": {
			call: func(c *Client) error {
				code, err := c.Exec(context.Background(), upper, []string{`C:\Program Files\t.exe`, "a b", "c"})
				return check(err, code == 9)
			},
			reply: fixed(`{"ExitCode": 9}`, nil),
			want:  [][]string{{"exec", "--raw", "--id", testID, "-r", "System", "-c", `"C:\Program Files\t.exe" "a b" c`}},
		},
		"stop": {
			call: func(c *Client) error { return c.Stop(context.Background(), upper) },
			reply: func(args []string) (string, error) {
				if args[0] == "list" {
					return `{"WindowsSandboxEnvironments": [{"Id": "` + otherID + `"}]}`, nil
				}
				return "", nil
			},
			want: [][]string{{"stop", "--id", testID}, {"list", "--raw"}},
		},
	} {
		t.Run(name, func(t *testing.T) {
			client, runner := newFake(tc.reply)
			if err := tc.call(client); err != nil {
				t.Fatal(err)
			}
			if len(runner.calls) != len(tc.want) {
				t.Fatalf("calls %q", runner.calls)
			}
			for i, call := range runner.calls {
				if call[0] != testBinary || !slices.Equal(call[1:], tc.want[i]) {
					t.Fatalf("call %d: %q", i, call)
				}
			}
		})
	}
}

func check(err error, ok bool) error {
	if err == nil && !ok {
		return errors.New("unexpected result")
	}
	return err
}

func TestStartOutput(t *testing.T) {
	for out, want := range map[string]error{
		`{"Id": "` + testID + `"}`:                            nil,
		`{"Id": "` + strings.ToUpper(testID) + `"}`:           nil,
		`{"Id": "` + testID + `", "State": "Running"}` + "\n": nil,
		`{"Id": "` + strings.ToUpper(otherID) + `"}`:          ErrIDMismatch,
		``:                                  ErrMalformedOutput,
		`{}`:                                ErrMalformedOutput,
		`{"Id": null}`:                      ErrMalformedOutput,
		`{"Id": 5}`:                         ErrMalformedOutput,
		`{"Id": "not-a-guid"}`:              ErrMalformedOutput,
		`{"Id": "{` + testID + `}"}`:        ErrMalformedOutput,
		`{"Id": "` + testID + `"} trailing`: ErrMalformedOutput,
		privateText:                         ErrMalformedOutput,
	} {
		client, _ := newFake(fixed(out, nil))
		err := client.Start(context.Background(), testID, Config{})
		if !errors.Is(err, want) || (want == nil) != (err == nil) {
			t.Fatalf("%q: %v", out, err)
		}
		if err != nil && (strings.Contains(err.Error(), "Configuration") || strings.Contains(err.Error(), privateText)) {
			t.Fatal("error leaked configuration or output", err)
		}
		var mismatch *MismatchError
		if errors.Is(want, ErrIDMismatch) && (!errors.As(err, &mismatch) || mismatch.Started != otherID) {
			t.Fatalf("mismatch did not carry the started ID: %v", err)
		}
	}
}

func TestListOutput(t *testing.T) {
	for out, want := range map[string][]string{
		listNone: {},
		listOne:  {testID},
		`{"WindowsSandboxEnvironments": [{"Id": "` + strings.ToUpper(testID) + `", "Name": "x"}, {"Id": "` + otherID + `"}], "Version": 2}`: {testID, otherID},
	} {
		client, _ := newFake(fixed(out, nil))
		ids, err := client.List(context.Background())
		if err != nil || ids == nil || !slices.Equal(ids, want) {
			t.Fatalf("%q: %q, %v", out, ids, err)
		}
	}
	for _, out := range []string{
		``,
		`{}`,
		`[]`,
		`{"WindowsSandboxEnvironments": null}`,
		`{"WindowsSandboxEnvironments": {}}`,
		`{"WindowsSandboxEnvironments": [null]}`,
		`{"WindowsSandboxEnvironments": [{}]}`,
		`{"WindowsSandboxEnvironments": [{"Id": 1}]}`,
		`{"WindowsSandboxEnvironments": [{"Id": "x"}]}`,
		`{"WindowsSandboxEnvironments": ["` + testID + `"]}`,
	} {
		client, _ := newFake(fixed(out, nil))
		if _, err := client.List(context.Background()); !errors.Is(err, ErrMalformedOutput) {
			t.Fatalf("%q: %v", out, err)
		}
	}
}

func TestExecOutput(t *testing.T) {
	for out, want := range map[string]uint32{
		`{"ExitCode": 0}`:                    0,
		`{"ExitCode": 5, "Extra": [1]}`:      5,
		`{"ExitCode": -1073741819}`:          3221225477,
		`{"ExitCode": 3221225477}`:           3221225477,
		"{\"ExitCode\":1}\r\n":               1,
		`{"Pid": 4, "ExitCode": 2147483647}`: 2147483647,
	} {
		client, _ := newFake(fixed(out, nil))
		code, err := client.Exec(context.Background(), testID, []string{`C:\a.exe`})
		if err != nil || code != want {
			t.Fatalf("%q: %d, %v", out, code, err)
		}
	}
	for _, out := range []string{``, `{}`, `{"ExitCode": null}`, `{"ExitCode": "1"}`, `{"ExitCode": 1.5}`, `{"ExitCode": 4294967296}`, `{"ExitCode": -2147483649}`, `Process exited with code: 1`} {
		client, _ := newFake(fixed(out, nil))
		if _, err := client.Exec(context.Background(), testID, []string{`C:\a.exe`, "secret-arg"}); !errors.Is(err, ErrMalformedOutput) || strings.Contains(err.Error(), "secret-arg") {
			t.Fatalf("%q: %v", out, err)
		}
	}
}

func TestVersionOutput(t *testing.T) {
	for _, out := range []string{"", "0.8.114", "0.8.114.0.1", "a.b.c.d", "0.8.114.65536", "0.8.-1.0", "0.8.114.0 beta", "0..114.0"} {
		client, _ := newFake(fixed(out, nil))
		if _, err := client.Version(context.Background()); !errors.Is(err, ErrMalformedOutput) {
			t.Fatalf("%q: %v", out, err)
		}
	}
}

func TestFailureClassification(t *testing.T) {
	exit := func(code int) error { return &command.ExitError{Name: "wsb.exe", Code: code} }
	for name, tc := range map[string]struct {
		err  error
		want error
	}{
		"single use signed":    {exit(-2147221002), ErrSlotBusy},
		"single use unsigned":  {exit(0x800401F6), ErrSlotBusy},
		"invalid state signed": {exit(-2147019873), ErrNotRunning},
		"invalid state":        {exit(0x8007139F), ErrNotRunning},
		"canceled":             {context.Canceled, context.Canceled},
	} {
		t.Run(name, func(t *testing.T) {
			client, _ := newFake(fixed("", tc.err))
			err := client.Start(context.Background(), testID, Config{})
			if !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
			_, err = client.Exec(context.Background(), testID, []string{`C:\a.exe`})
			if !errors.Is(err, tc.want) {
				t.Fatal(err)
			}
		})
	}
	client, _ := newFake(fixed(privateText, exit(1)))
	_, err := client.Exec(context.Background(), testID, []string{`C:\a.exe`, "secret-arg"})
	var failure *ExitError
	if !errors.As(err, &failure) || failure.Code != 1 || failure.Op != "exec" || errors.Is(err, ErrSlotBusy) || errors.Is(err, ErrNotRunning) {
		t.Fatal(err)
	}
	if err.Error() != "wsb exec failed (exit 0x00000001)" {
		t.Fatal(err)
	}
}

func TestStopConfirmsAbsence(t *testing.T) {
	lists := 0
	client, _ := newFake(func(args []string) (string, error) {
		if args[0] != "list" {
			return "", nil
		}
		lists++
		if lists < 3 {
			return listOne, nil
		}
		return listNone, nil
	})
	// Windows timers tick about every 15.6 ms, so two polls can outlast the
	// fake's short window; this case must not depend on scheduling.
	client.stopConfirm = time.Minute
	if err := client.Stop(context.Background(), testID); err != nil || lists != 3 {
		t.Fatal(lists, err)
	}

	client, runner := newFake(func(args []string) (string, error) {
		if args[0] == "list" {
			return listOne, nil
		}
		return "", nil
	})
	if err := client.Stop(context.Background(), testID); !errors.Is(err, ErrStillListed) || len(runner.calls) < 3 {
		t.Fatal(len(runner.calls), err)
	}

	client, _ = newFake(func(args []string) (string, error) {
		if args[0] == "list" {
			return "", &command.ExitError{Name: "wsb.exe", Code: 7}
		}
		return "", nil
	})
	var failure *ExitError
	if err := client.Stop(context.Background(), testID); !errors.As(err, &failure) || failure.Op != "list" {
		t.Fatal(err)
	}
}

func TestInvalidInputsRunNothing(t *testing.T) {
	client, runner := newFake(fixed("", errors.New("ran")))
	ctx := context.Background()
	for _, id := range []string{"", "not-a-guid", "{" + testID + "}", strings.Replace(testID, "6", "g", 1), strings.ReplaceAll(testID, "-", "_"), testID + "0"} {
		if client.Start(ctx, id, Config{}) == nil || client.Stop(ctx, id) == nil {
			t.Fatal(id)
		}
		if _, err := client.Exec(ctx, id, []string{`C:\a.exe`}); err == nil {
			t.Fatal(id)
		}
	}
	if client.Start(ctx, testID, Config{MemoryMB: 1}) == nil {
		t.Fatal("invalid config accepted")
	}
	if _, err := client.Exec(ctx, testID, []string{"a.exe"}); err == nil {
		t.Fatal("relative program accepted")
	}
	if len(runner.calls) != 0 {
		t.Fatalf("ran %q", runner.calls)
	}
}

func TestNewIgnoresPath(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "wsb.exe"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Chdir(t.TempDir())
	c, err := New(command.Native{})
	if err != nil {
		if !errors.Is(err, ErrUnavailable) && !elevated() {
			t.Fatal(err)
		}
		return
	}
	if !filepath.IsAbs(c.Binary) || filepath.Base(filepath.Dir(c.Binary)) != "WindowsApps" {
		t.Fatal("expected a Windows app execution alias")
	}
}
