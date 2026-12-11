package imagefactory

type nativeFailure struct {
	ExitCode *int32 `json:"exit_code"`
	Excerpt  string `json:"excerpt,omitempty"`
}

// Accept up to two exact public lines emitted by native_tool.ps1. Guest
// diagnostics can contain arbitrary paths or secrets even at small sizes.
func publicNativeExcerpt(excerpt string) string {
	safe := []string{
		"Access is denied.",
		"The operation completed successfully.",
		"The parameter is incorrect.",
		"The system cannot find the file specified.",
		"The boot configuration data store could not be opened.",
	}
	for _, first := range safe {
		if excerpt == first {
			return first
		}
		for _, second := range safe {
			if excerpt == first+" "+second {
				return first + " " + second
			}
		}
	}
	return ""
}
