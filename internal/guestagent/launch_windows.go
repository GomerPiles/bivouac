package guestagent

import (
	"context"
	"errors"
	"os"
	"strings"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	localSystemSID = "S-1-5-18"
	// Logon can fire before WTS exposes the token. Bound the wait to one
	// restart interval so the task's normal retry policy still applies.
	consoleWait = time.Minute
	consolePoll = time.Second
)

type taskPayload struct {
	argv []string
	user string // Empty for the runner, which uses Winlogon's account.
}

func launchPayload(path, caller string, args []string) (taskPayload, error) {
	if !strings.EqualFold(path, WindowsPath) || caller != localSystemSID {
		return taskPayload{}, errors.New("guest launcher identity refused")
	}
	if len(args) == 3 && args[0] == "agent" && args[1] == "--user" && args[2] != "" {
		return taskPayload{argv: []string{WindowsPath, "guest-agent", "--user", args[2]}, user: args[2]}, nil
	}
	if len(args) == 1 && args[0] == "runner" {
		return taskPayload{argv: []string{WindowsPath, "guest", "windows", "detached"}}, nil
	}
	return taskPayload{}, errors.New("invalid guest launcher arguments")
}

func expectedLaunchSID(user string, autologon, local string) (string, error) {
	if autologon == "" || (user != "" && local != autologon) {
		return "", errors.New("guest launcher account refused")
	}
	return autologon, nil
}

func localLaunchSID(user string) string {
	computer, err := windows.ComputerName()
	if err != nil || strings.ContainsAny(user, `\/@`) {
		return ""
	}
	sid, domain, kind, err := windows.LookupSID("", computer+`\`+user)
	if err != nil || kind != windows.SidTypeUser || !strings.EqualFold(domain, computer) {
		return ""
	}
	return sid.String()
}

func tokenDWORD(token windows.Token, class uint32) (uint32, error) {
	var value, returned uint32
	// #nosec G103 -- Fixed DWORD token-information output.
	if err := windows.GetTokenInformation(token, class, (*byte)(unsafe.Pointer(&value)), 4, &returned); err != nil {
		return 0, err
	}
	if returned != 4 {
		return 0, errors.New("invalid token information")
	}
	return value, nil
}

func queryConsoleToken() (windows.Token, uint32, error) {
	session := windows.WTSGetActiveConsoleSessionId()
	if session == 0 || session == ^uint32(0) {
		return 0, session, windows.ERROR_NO_TOKEN
	}
	var token windows.Token
	err := windows.WTSQueryUserToken(session, &token)
	return token, session, err
}

func waitForConsoleToken(ctx context.Context, agent bool, query func() (windows.Token, uint32, error), wait func(context.Context, time.Duration) error) (windows.Token, uint32, error) {
	var retries int
	if agent {
		retries = int(consoleWait / consolePoll)
	}
	// Cap both the polling interval count and elapsed time between attempts.
	ctx, cancel := context.WithTimeout(ctx, consoleWait)
	defer cancel()
	for ctx.Err() == nil {
		token, session, err := query()
		if err == nil {
			return token, session, nil
		}
		// Only a missing token is the logon race. Other WTS errors fail now and
		// leave recovery to the task's RestartOnFailure policy.
		if retries == 0 || !errors.Is(err, windows.ERROR_NO_TOKEN) || wait(ctx, consolePoll) != nil {
			break
		}
		retries--
	}
	return 0, 0, errors.New("guest launcher console token unavailable")
}

func waitConsolePoll(ctx context.Context, interval time.Duration) error {
	timer := time.NewTimer(interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func launchTokenFacts(token windows.Token, console uint32) (sessionFacts, error) {
	user, err := token.GetTokenUser()
	if err != nil {
		return sessionFacts{}, err
	}
	session, err := tokenDWORD(token, windows.TokenSessionId)
	if err != nil {
		return sessionFacts{}, err
	}
	elevation, err := tokenDWORD(token, windows.TokenElevationType)
	return sessionFacts{user: user.User.Sid.String(), process: session, console: console, elevation: elevation, elevated: token.IsElevated()}, err
}

// LaunchTask starts only the installed agent or trampoline from the SYSTEM task.
func LaunchTask(ctx context.Context, args []string) (uint32, error) {
	path, err := os.Executable()
	if err != nil {
		return 0, errors.New("guest launcher identity unavailable")
	}
	self, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return 0, errors.New("guest launcher identity unavailable")
	}
	payload, err := launchPayload(path, self.User.Sid.String(), args)
	if err != nil {
		return 0, err
	}
	directory := guestDirectory
	var local string
	if payload.user != "" {
		local = localLaunchSID(payload.user)
		directory, err = windows.GetSystemDirectory()
		if err != nil {
			return 0, errors.New("guest launcher working directory unavailable")
		}
	}
	autologon, err := readAutologonSID()
	if err != nil {
		return 0, errors.New("guest launcher account unavailable")
	}
	expected, err := expectedLaunchSID(payload.user, autologon, local)
	if err != nil {
		return 0, err
	}
	process, err := startWithConsoleToken(ctx, payload, expected, directory)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseHandle(process) }()
	state, err := windows.WaitForSingleObject(process, windows.INFINITE)
	if err != nil || state != windows.WAIT_OBJECT_0 {
		return 0, errors.New("guest payload wait failed")
	}
	var code uint32
	if err := windows.GetExitCodeProcess(process, &code); err != nil {
		return 0, errors.New("guest payload status unavailable")
	}
	return code, nil
}

func startWithConsoleToken(ctx context.Context, payload taskPayload, expected, directory string) (windows.Handle, error) {
	original, console, err := waitForConsoleToken(ctx, payload.user != "", queryConsoleToken, waitConsolePoll)
	if err != nil {
		return 0, err
	}
	defer func() { _ = original.Close() }()
	token := original
	refused := errors.New("guest launcher console token refused")
	facts, err := launchTokenFacts(token, console)
	if err != nil || facts.user != expected || facts.process != console {
		return 0, refused
	}
	if facts.elevation == elevationLimited {
		linked, err := token.GetLinkedToken()
		if err != nil {
			return 0, refused
		}
		defer func() { _ = linked.Close() }()
		token = linked
		facts, err = launchTokenFacts(token, console)
		if err != nil {
			return 0, refused
		}
	}
	if !sessionAllowed(facts, expected) {
		return 0, refused
	}
	return startConsolePayload(token, console, payload.argv, directory)
}

func startConsolePayload(token windows.Token, console uint32, argv []string, directory string) (windows.Handle, error) {
	failed := errors.New("guest payload start failed")
	application, err := windows.UTF16PtrFromString(WindowsPath)
	if err != nil {
		return 0, failed
	}
	command, err := windows.UTF16PtrFromString(windows.ComposeCommandLine(argv))
	if err != nil {
		return 0, failed
	}
	dir, err := windows.UTF16PtrFromString(directory)
	if err != nil {
		return 0, failed
	}
	var env *uint16
	if err := windows.CreateEnvironmentBlock(&env, token, false); err != nil {
		return 0, failed
	}
	defer func() { _ = windows.DestroyEnvironmentBlock(env) }()
	desktop, err := windows.UTF16PtrFromString(`WinSta0\Default`)
	if err != nil {
		return 0, failed
	}
	startup := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: desktop, Flags: windows.STARTF_USESHOWWINDOW, ShowWindow: windows.SW_HIDE}
	var process windows.ProcessInformation
	// The SYSTEM task's job permits silent breakaway. The runner listener
	// creates its own hidden console later for Ctrl+C cancellation.
	flags := uint32(windows.CREATE_UNICODE_ENVIRONMENT | windows.CREATE_NO_WINDOW)
	if windows.WTSGetActiveConsoleSessionId() != console {
		return 0, errors.New("guest launcher console changed")
	}
	if err := windows.CreateProcessAsUser(token, application, command, nil, nil, false, flags, env, dir, &startup, &process); err != nil {
		return 0, failed
	}
	_ = windows.CloseHandle(process.Thread)
	return process.Process, nil
}
