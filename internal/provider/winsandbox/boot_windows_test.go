package winsandbox

import "testing"

func TestBootIdentifierStable(t *testing.T) {
	if id := bootID(); id == "" || id != bootID() {
		t.Fatal("host boot identifier unavailable or changed")
	}
}

func TestSandboxControlRejectsHost(t *testing.T) {
	for _, args := range [][]string{{"public", "0"}, {"delivery"}, {"listen"}} {
		if _, err := Guest(t.Context(), args); err == nil {
			t.Fatal("guest operation allowed outside Sandbox", args)
		}
	}
}
