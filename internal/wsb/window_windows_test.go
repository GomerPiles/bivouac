package wsb

import (
	"strings"
	"testing"
)

func TestMatchesSession(t *testing.T) {
	const client = `"C:\Program Files\Sandbox\WindowsSandboxRemoteSession.exe" `
	for _, tc := range []struct {
		args string
		want bool
	}{
		{"--id " + testID, true},
		{"--id \"" + strings.ToUpper(testID) + "\"", true},
		{"--id " + otherID, false},
		{"--id " + testID + "0", false},
		{"--other " + testID, false},
		{"--id " + testID + " --id " + otherID, false},
		{"", false},
	} {
		if matchesSession(client+tc.args, testID) != tc.want {
			t.Errorf("unexpected match for %q", tc.args)
		}
	}
}
