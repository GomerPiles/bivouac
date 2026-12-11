//go:build windows

package imagefactory

import (
	"encoding/json"
	"fmt"
	"strings"
)

func nativeFailureShape(b []byte) error {
	var failure nativeFailure
	if json.Unmarshal(b, &failure) == nil {
		return failure.diagnostic()
	}
	return nil
}

func (f *nativeFailure) diagnostic() error {
	if f == nil || f.ExitCode == nil || *f.ExitCode == 0 {
		return nil
	}
	if excerpt := publicNativeExcerpt(f.Excerpt); excerpt != "" {
		return fmt.Errorf("native tool exit=%d (%s)", *f.ExitCode, excerpt)
	}
	return fmt.Errorf("native tool exit=%d", *f.ExitCode)
}

func validRunnerVersion(version string) bool {
	parts := strings.SplitN(version, ".", 4)
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if len(part) == 0 || len(part) > 4 {
			return false
		}
		for _, ch := range part {
			if ch < '0' || ch > '9' {
				return false
			}
		}
	}
	return true
}
