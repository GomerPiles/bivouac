//go:build windows

package guestagent

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

type taskElement struct {
	XMLName  xml.Name
	Text     string        `xml:",chardata"`
	Children []taskElement `xml:",any"`
}

func (e taskElement) elements(name string) []taskElement {
	var found []taskElement
	for _, c := range e.Children {
		if c.XMLName.Local == name {
			found = append(found, c)
		}
	}
	return found
}
func (e taskElement) one(name string) taskElement {
	children := e.elements(name)
	if len(children) == 1 {
		return children[0]
	}
	return taskElement{}
}
func (e taskElement) value(name string) string {
	c := e.one(name)
	if len(c.Children) != 0 {
		return ""
	}
	return c.Text
}

func (e taskElement) setting(name, defaultValue string) string {
	if len(e.elements(name)) == 0 {
		return defaultValue
	}
	return e.value(name) // Duplicates and malformed explicit values never default.
}

func resolveTaskSID(account string, resolve func(string) string) string {
	if account == "" {
		return ""
	}
	if sid, err := windows.StringToSid(account); err == nil {
		return sid.String()
	}
	return resolve(account)
}

// Bound bytes, depth and node count before decoding. Directives, duplicate
// sections and additional action types cannot disappear in struct decoding.
func taskFacts(raw []byte, name, user, sid string, resolve func(string) string) (TaskFacts, error) {
	var facts TaskFacts
	bad := errors.New("task facts unavailable")
	if len(raw) == 0 || len(raw) > 65536 {
		return facts, bad
	}
	if len(raw) > 1 && (raw[0] == 0xff && raw[1] == 0xfe || raw[1] == 0) {
		if len(raw)%2 != 0 {
			return facts, bad
		}
		words := make([]uint16, 0, len(raw)/2)
		for i := 0; i < len(raw); i += 2 {
			words = append(words, uint16(raw[i])|uint16(raw[i+1])<<8)
		}
		raw = []byte(strings.TrimPrefix(string(utf16.Decode(words)), "\ufeff"))
	}
	decoder := func() *xml.Decoder {
		d := xml.NewDecoder(bytes.NewReader(raw))
		d.CharsetReader = func(label string, r io.Reader) (io.Reader, error) {
			if strings.EqualFold(label, "UTF-16") || strings.EqualFold(label, "UTF-8") {
				return r, nil
			}
			return nil, bad
		}
		return d
	}
	d := decoder()
	depth, nodes, roots := 0, 0, 0
	for {
		token, err := d.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return facts, bad
		}
		switch t := token.(type) {
		case xml.StartElement:
			if depth == 0 {
				roots++
			}
			depth++
			nodes++
			if depth > 16 || nodes > 512 {
				return facts, bad
			}
		case xml.EndElement:
			depth--
		case xml.Directive:
			return facts, bad
		case xml.CharData:
			if depth == 0 && strings.TrimSpace(string(t)) != "" {
				return facts, bad
			}
		}
	}
	var task taskElement
	if roots != 1 || decoder().Decode(&task) != nil || task.XMLName.Local != "Task" {
		return facts, bad
	}
	principals := task.one("Principals")
	actions := task.one("Actions")
	if len(principals.Children) != 1 || principals.Children[0].XMLName.Local != "Principal" || len(actions.Children) != 1 || actions.Children[0].XMLName.Local != "Exec" {
		return facts, bad
	}
	p, a := principals.Children[0], actions.Children[0]
	// The scheduler's XML represents service accounts with UserId alone.
	// Its LogonType enumeration has no ServiceAccount value.
	facts.TaskSystem = resolveTaskSID(p.value("UserId"), resolve) == localSystemSID && len(p.elements("LogonType")) == 0 && len(p.elements("GroupId")) == 0
	facts.TaskHighest = p.value("RunLevel") == "HighestAvailable"
	command := strings.EqualFold(a.value("Command"), WindowsPath)
	settings := task.one("Settings")
	if settings.value("Priority") == "4" {
		facts.TaskPriority = 4
	}
	// Priority, time limit and the battery flags must override schema defaults.
	// https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-schema
	policy := len(task.elements("Settings")) == 1 && settings.setting("MultipleInstancesPolicy", "IgnoreNew") == "IgnoreNew" && settings.value("ExecutionTimeLimit") == "PT0S" &&
		settings.setting("AllowStartOnDemand", "true") == "true" && settings.setting("Enabled", "true") == "true" && settings.setting("RunOnlyIfIdle", "false") == "false" &&
		settings.setting("RunOnlyIfNetworkAvailable", "false") == "false" && settings.value("DisallowStartIfOnBatteries") == "false" && settings.value("StopIfGoingOnBatteries") == "false"
	triggers := task.one("Triggers")
	switch name {
	case WindowsRunnerTaskName:
		facts.TaskAction = command && a.value("Arguments") == "guest-launch runner" && strings.EqualFold(a.value("WorkingDirectory"), guestDirectory)
		facts.TaskPolicy = policy && len(task.elements("Triggers")) <= 1 && len(triggers.Children) == 0 && len(settings.elements("RestartOnFailure")) == 0
	case WindowsTaskName:
		facts.TaskAction = command && user != "" && a.value("Arguments") == "guest-launch agent --user "+user && len(a.elements("WorkingDirectory")) == 0
		logon := triggers.one("LogonTrigger")
		restart := settings.one("RestartOnFailure")
		facts.TaskPolicy = policy && len(triggers.Children) == 1 && logon.setting("Enabled", "true") == "true" &&
			sid != "" && resolveTaskSID(logon.value("UserId"), resolve) == sid && restart.value("Interval") == "PT1M" && restart.value("Count") == "3"
	default:
		return TaskFacts{}, bad
	}
	return facts, nil
}

// Compare effective task-object DACL entries, not a textual SDDL spelling.
// SYSTEM and Administrators have full control. Task Scheduler stores the DACL
// without the protected flag, so in the root task folder it also inherits that
// folder's SYSTEM and Administrators entries (observed on Windows 11 26300).
// Registration suppresses the principal's read entry: a task's own user may
// run a task it can read, even unelevated. No other principal is accepted,
// explicit or inherited.
func taskSecurity(text string) bool {
	sd, err := windows.SecurityDescriptorFromString(text)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil || (!owner.IsWellKnown(windows.WinLocalSystemSid) && !owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
		return false
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil || acl.AceCount < 2 || acl.AceCount > 16 {
		return false
	}
	seen := map[string]bool{}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil || ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return false
		}
		// #nosec G103 -- GetAce validates the variable-sized SID.
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		system, admins := sid.IsWellKnown(windows.WinLocalSystemSid), sid.IsWellKnown(windows.WinBuiltinAdministratorsSid)
		// The unprotected DACL inherits the task folder's entries; only
		// SYSTEM and Administrators may appear that way, with any access.
		if ace.Header.AceFlags == windows.INHERITED_ACE {
			if !system && !admins {
				return false
			}
			continue
		}
		if ace.Header.AceFlags != 0 {
			return false
		}
		key := sid.String()
		if seen[key] {
			return false
		}
		seen[key] = true
		if !system && !admins {
			return false
		}
		if uint32(ace.Mask) != 0x1f01ff { // FILE_ALL_ACCESS
			return false
		}
	}
	return seen["S-1-5-18"] && seen["S-1-5-32-544"]
}

// securityShape describes a descriptor with fixed tokens only, never a SID.
func securityShape(text, principal string) string {
	sd, err := windows.SecurityDescriptorFromString(text)
	if err != nil {
		return "parse"
	}
	kind := func(sid *windows.SID) string {
		switch {
		case sid == nil:
			return "none"
		case sid.IsWellKnown(windows.WinLocalSystemSid):
			return "SY"
		case sid.IsWellKnown(windows.WinBuiltinAdministratorsSid):
			return "BA"
		case principal != "" && sid.String() == principal:
			return "P"
		}
		return "X"
	}
	owner, _, _ := sd.Owner()
	shape := "owner=" + kind(owner)
	control, _, err := sd.Control()
	if err == nil && control&windows.SE_DACL_PROTECTED != 0 {
		shape += " protected"
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		return shape + " dacl=none"
	}
	for i := uint32(0); i < uint32(acl.AceCount) && i < 16; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if windows.GetAce(acl, i, &ace) != nil {
			return shape + " ace=unreadable"
		}
		// #nosec G103 -- GetAce validates the variable-sized SID.
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		shape += fmt.Sprintf(" %s:%d:%x:%x", kind(sid), ace.Header.AceType, uint32(ace.Mask), ace.Header.AceFlags)
	}
	return shape
}

func taskOutput(ctx context.Context, limit time.Duration, input io.Reader, binary string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, limit)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	cmd.Stdin = input
	var b selftestBuffer
	cmd.Stdout = &b
	cmd.Stderr = io.Discard
	if cmd.Run() != nil {
		return nil, errors.New("task facts unavailable")
	}
	return b.Bytes(), nil
}

func readTaskDefinition(ctx context.Context, name, user, sid string) (TaskFacts, error) {
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return TaskFacts{}, errors.New("task facts unavailable")
	}
	raw, err := taskOutput(ctx, 10*time.Second, nil, filepath.Join(system, "schtasks.exe"), "/Query", "/TN", name, "/XML")
	if err != nil {
		return TaskFacts{}, err
	}
	facts, err := taskFacts(raw, name, user, sid, func(name string) string {
		sid, _, _, err := windows.LookupSID("", name)
		if err != nil {
			return ""
		}
		return sid.String()
	})
	if err != nil {
		return facts, err
	}
	return facts, nil
}

// Only installation self-test queries the current DACL. Runtime trusts the
// descriptor verified before publication of the immutable source image.
func readTaskFacts(ctx context.Context, name, user, sid string) (TaskFacts, error) {
	facts, err := readTaskDefinition(ctx, name, user, sid)
	if err != nil {
		return facts, err
	}
	system, err := windows.GetSystemDirectory()
	if err != nil {
		return facts, err
	}
	// Read the registered object's DACL and numeric service-account type.
	// XML contains neither proof. The task name arrives as data on stdin.
	raw, err := taskOutput(ctx, time.Minute, strings.NewReader(name), filepath.Join(system, `WindowsPowerShell\v1.0\powershell.exe`), "-NoProfile", "-NonInteractive", "-Command", `$ErrorActionPreference='Stop';$name=[Console]::In.ReadToEnd();$s=New-Object -ComObject Schedule.Service;try{$s.Connect();$f=$s.GetFolder('\');try{$t=$f.GetTask($name);try{[Console]::Out.WriteLine([int]$t.Definition.Principal.LogonType);[Console]::Out.Write($t.GetSecurityDescriptor(5))}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($t)}}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($f)}}finally{[void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($s)}`)
	if err != nil {
		facts.SecurityShape = "query"
		return facts, err
	}
	return taskRegistrationFacts(facts, string(raw), sid), nil
}

func taskRegistrationFacts(facts TaskFacts, raw, sid string) TaskFacts {
	logon, descriptor, ok := strings.Cut(raw, "\n")
	facts.TaskSystem = facts.TaskSystem && ok && strings.TrimSuffix(logon, "\r") == "5" // TASK_LOGON_SERVICE_ACCOUNT
	facts.TaskSecurity = taskSecurity(descriptor)
	if !facts.TaskSecurity {
		facts.SecurityShape = securityShape(descriptor, sid)
	}
	return facts
}

// CheckRunnerTask is the pre-marker launch proof. It never queries run state.
func CheckRunnerTask(ctx context.Context) error {
	facts, err := readTaskDefinition(ctx, WindowsRunnerTaskName, "", "")
	if err != nil || !facts.ValidDefinition() {
		return errors.New("runner task unavailable")
	}
	return nil
}
