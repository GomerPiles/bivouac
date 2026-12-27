package setup

import "errors"

// Check reports one host prerequisite without exposing local paths or identifiers.
type Check struct {
	Name, Detail string
	Blocked      bool
	repair       string
	manual       bool
}

// ManualPrerequisite returns the first prerequisite that must be resolved
// before setup can propose Windows changes.
func ManualPrerequisite(checks []Check) error {
	for _, check := range checks {
		if check.Blocked && check.manual {
			return errors.New(check.Detail)
		}
	}
	return nil
}
