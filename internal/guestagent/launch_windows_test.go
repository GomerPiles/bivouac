package guestagent

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestGuestLaunchPayload(t *testing.T) {
	for _, tc := range []struct {
		name, path, caller string
		args, want         []string
	}{
		{"agent", WindowsPath, localSystemSID, []string{"agent", "--user", "imageuser"}, []string{WindowsPath, "guest-agent", "--user", "imageuser"}},
		{"runner", strings.ToLower(WindowsPath), localSystemSID, []string{"runner"}, []string{WindowsPath, "guest", "windows", "detached"}},
		{"wrong path", `C:\other.exe`, localSystemSID, []string{"runner"}, nil},
		{"non SYSTEM", WindowsPath, taskTestSID, []string{"runner"}, nil},
		{"unknown mode", WindowsPath, localSystemSID, []string{"listener"}, nil},
		{"runner extra", WindowsPath, localSystemSID, []string{"runner", "extra"}, nil},
		{"agent extra", WindowsPath, localSystemSID, []string{"agent", "--user", "imageuser", "extra"}, nil},
		{"agent missing user", WindowsPath, localSystemSID, []string{"agent", "--user"}, nil},
		{"agent empty user", WindowsPath, localSystemSID, []string{"agent", "--user", ""}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := launchPayload(tc.path, tc.caller, tc.args)
			if (err == nil) != (tc.want != nil) || !slices.Equal(payload.argv, tc.want) {
				t.Fatal("launcher argv admission differs")
			}
		})
	}
}

func TestGuestLaunchAccountAndToken(t *testing.T) {
	for _, tc := range []struct {
		user, autologon, local string
		ok                     bool
	}{
		{"", taskTestSID, "", true},
		{"imageuser", taskTestSID, taskTestSID, true},
		{"imageuser", taskTestSID, "", false},
		{"imageuser", taskTestSID, "another-sid", false},
		{"", "", "", false},
	} {
		sid, err := expectedLaunchSID(tc.user, tc.autologon, tc.local)
		if (err == nil) != tc.ok || (tc.ok && sid != taskTestSID) {
			t.Fatal("launcher account admission differs")
		}
	}
	for _, tc := range []struct {
		name   string
		change func(*sessionFacts)
		ok     bool
	}{
		{"full", func(*sessionFacts) {}, true},
		{"unsplit elevated", func(f *sessionFacts) { f.elevation = elevationDefault }, true},
		{"limited", func(f *sessionFacts) { f.elevation = elevationLimited }, false},
		{"not elevated", func(f *sessionFacts) { f.elevated = false }, false},
		{"wrong session", func(f *sessionFacts) { f.process++ }, false},
		{"no console", func(f *sessionFacts) { f.console = ^uint32(0) }, false},
		{"session zero", func(f *sessionFacts) { f.process, f.console = 0, 0 }, false},
		{"wrong user", func(f *sessionFacts) { f.user = "another-sid" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			facts := sessionFacts{process: 1, console: 1, elevation: elevationFull, elevated: true, user: taskTestSID}
			tc.change(&facts)
			if sessionAllowed(facts, taskTestSID) != tc.ok {
				t.Fatal("launcher token admission differs")
			}
		})
	}
}

func TestGuestLaunchConsoleTokenRetry(t *testing.T) {
	for _, tc := range []struct {
		name                string
		agent               bool
		queryErr            error
		readyAt, wantProbes int
		stopWait            bool
	}{
		{"logon race", true, windows.ERROR_NO_TOKEN, 3, 3, false},
		{"bounded", true, windows.ERROR_NO_TOKEN, 0, 61, false},
		{"runner fails promptly", false, windows.ERROR_NO_TOKEN, 0, 1, false},
		{"access denied", true, windows.ERROR_ACCESS_DENIED, 0, 1, false},
		{"cancelled wait", true, windows.ERROR_NO_TOKEN, 0, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			probes, pauses := 0, 0
			token, session, err := waitForConsoleToken(ctx, tc.agent, func() (windows.Token, uint32, error) {
				probes++
				if probes == tc.readyAt {
					return 42, 1, nil
				}
				return 0, 0, tc.queryErr
			}, func(ctx context.Context, interval time.Duration) error {
				pauses++
				deadline, ok := ctx.Deadline()
				if interval != time.Second || !ok || time.Until(deadline) > time.Minute {
					t.Fatal("console token wait lacks the expected time bound")
				}
				if tc.stopWait {
					cancel()
				}
				return ctx.Err()
			})
			if probes != tc.wantProbes || (err == nil) != (tc.readyAt != 0) {
				t.Fatal("console token retry differs", probes, err)
			}
			wantPauses := probes - 1
			if tc.stopWait {
				wantPauses++
			}
			if pauses != wantPauses || (err == nil && (token != 42 || session != 1)) {
				t.Fatal("console token wait or handoff differs")
			}
		})
	}
}
