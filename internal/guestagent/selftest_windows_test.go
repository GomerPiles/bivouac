//go:build windows

package guestagent

import (
	"encoding/binary"
	"strings"
	"testing"
	"unicode/utf16"

	"golang.org/x/sys/windows"
)

const agentTaskXML = `<Task>
<RegistrationInfo><SecurityDescriptor>O:BAD:(A;;FA;;;SY)(A;;FA;;;BA)</SecurityDescriptor></RegistrationInfo>
<Triggers><LogonTrigger><UserId>imageuser</UserId></LogonTrigger></Triggers>
<Principals><Principal><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
<Settings><Priority>4</Priority><ExecutionTimeLimit>PT0S</ExecutionTimeLimit><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure></Settings>
<Actions><Exec><Command>C:\Program Files\Bivouac\bivouac.exe</Command><Arguments>guest-launch agent --user imageuser</Arguments></Exec></Actions>
</Task>`

const taskTestSID = "S-1-5-21-1-2-3-1001"

func taskTestResolve(account string) string {
	switch account {
	case "imageuser":
		return taskTestSID
	case `NT AUTHORITY\SYSTEM`:
		return localSystemSID
	}
	return ""
}

func TestAgentTaskDefinitionRefusals(t *testing.T) {
	for _, mode := range []string{"valid", "utf16", "principal", "priority", "interactive", "action", "highest", "DTD", "trigger user", "disabled trigger", "extra trigger", "missing trigger", "restart count", "restart interval"} {
		t.Run(mode, func(t *testing.T) {
			text := `<?xml version="1.0" encoding="UTF-16"?>` + agentTaskXML
			switch mode {
			case "principal":
				text = strings.ReplaceAll(text, localSystemSID, taskTestSID)
			case "priority":
				text = strings.ReplaceAll(text, ">4<", ">7<")
			case "interactive":
				text = strings.ReplaceAll(text, "</Principal>", "<LogonType>InteractiveToken</LogonType></Principal>")
			case "highest":
				text = strings.ReplaceAll(text, "HighestAvailable", "LeastPrivilege")
			case "action":
				text = strings.ReplaceAll(text, "--user imageuser", "--user other")
			case "DTD":
				text = `<!DOCTYPE Task>` + text
			case "trigger user":
				text = strings.ReplaceAll(text, "<UserId>imageuser", "<UserId>otheruser")
			case "disabled trigger":
				text = strings.ReplaceAll(text, "</LogonTrigger>", "<Enabled>false</Enabled></LogonTrigger>")
			case "extra trigger":
				text = strings.ReplaceAll(text, "</Triggers>", "<BootTrigger/></Triggers>")
			case "missing trigger":
				text = strings.ReplaceAll(text, "<LogonTrigger><UserId>imageuser</UserId></LogonTrigger>", "")
			case "restart count":
				text = strings.ReplaceAll(text, "<Count>3", "<Count>1")
			case "restart interval":
				text = strings.ReplaceAll(text, "PT1M", "PT1H")
			}
			b := []byte(text)
			if mode == "utf16" {
				b = []byte{0xff, 0xfe}
				for _, word := range utf16.Encode([]rune(text)) {
					b = binary.LittleEndian.AppendUint16(b, word)
				}
			}
			facts, err := taskFacts(b, WindowsTaskName, "imageuser", taskTestSID, taskTestResolve)
			valid := err == nil && facts.ValidDefinition()
			if valid != (mode == "valid" || mode == "utf16") {
				t.Fatal("invalid task facts decision")
			}
		})
	}
}

func TestTaskFactsLogonTriggerUserID(t *testing.T) {
	const otherSID = "S-1-5-21-1-2-3-1002"
	for _, tc := range []struct {
		name        string
		userID      string
		wantMatch   bool
		wantResolve bool
	}{
		{"SID match", taskTestSID, true, false},
		{"SID mismatch", otherSID, false, false},
		{"account match", "imageuser", true, true},
		{"account mismatch", "otheruser", false, true},
		{"unresolvable account", "unknownuser", false, true},
		{"malformed SID", "S-1-5-invalid", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := strings.ReplaceAll(agentTaskXML, "<UserId>imageuser", "<UserId>"+tc.userID)
			resolved := false
			resolve := func(name string) string {
				resolved = true
				switch name {
				case "imageuser":
					return taskTestSID
				case "otheruser":
					return otherSID
				}
				return ""
			}
			facts, err := taskFacts([]byte(raw), WindowsTaskName, "imageuser", taskTestSID, resolve)
			if err != nil {
				t.Fatal(err)
			}
			if facts.TaskPolicy != tc.wantMatch || resolved != tc.wantResolve {
				t.Fatalf("trigger user match = %t, account lookup = %t, want %t, %t", facts.TaskPolicy, resolved, tc.wantMatch, tc.wantResolve)
			}
		})
	}
}

func TestInstalledAgentSecurityFacts(t *testing.T) {
	good := "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;" + installerSID + ")(A;;0x1200a9;;;BU)"
	for _, mode := range []string{"valid", "user write", "owner", "inheritance", "extra principal"} {
		t.Run(mode, func(t *testing.T) {
			text := good
			switch mode {
			case "user write":
				text = strings.ReplaceAll(text, "0x1200a9", "FA")
			case "owner":
				text = strings.ReplaceAll(text, "O:BA", "O:BU")
			case "inheritance":
				text = strings.ReplaceAll(text, "D:P", "D:")
			case "extra principal":
				text += "(A;;FA;;;WD)"
			}
			sd, err := windows.SecurityDescriptorFromString(text)
			if err != nil {
				t.Fatal(err)
			}
			owner, protected, expected := installationSecurity(sd)
			if (owner && protected && expected) != (mode == "valid") {
				t.Fatal("untrusted agent ACL admitted")
			}
		})
	}
}
