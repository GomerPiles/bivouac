package command

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestExitErrorKeepsMessage(t *testing.T) {
	err := fmt.Errorf("wrapped: %w", &ExitError{Name: "wsb.exe", Code: -2147221002})
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != -2147221002 || exit.Error() != "native command wsb.exe failed (exit -2147221002)" {
		t.Fatal(err)
	}
}

func TestBoundedNativeCommandOutput(t *testing.T) {
	var b boundedOutput
	data := []byte(strings.Repeat("x", DefaultLimit+10))
	n, err := b.Write(data)
	if n != len(data) || err != nil || !b.overflow || len(b.data) != DefaultLimit {
		t.Fatal("output bound failed")
	}
}
