package setup

import "errors"

const (
	installOpenSSH       = "Install OpenSSH Client"
	enableWHP            = "Enable Windows Hypervisor Platform"
	enableVirtualization = "Enable Hyper-V and Windows Hypervisor Platform"
	enableSandbox        = "Enable Windows Sandbox"
)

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

// Repairs lists only changes setup can make. Leave firmware and driver changes to the owner.
func Repairs(checks []Check) []string {
	if ManualPrerequisite(checks) != nil {
		return nil
	}
	var steps []string
	for _, step := range []string{installOpenSSH, enableWHP, enableVirtualization, enableSandbox, "Start hns", "Start vmcompute", "Start vmms"} {
		for _, check := range checks {
			if check.Blocked && check.repair == step {
				steps = append(steps, step)
				break
			}
		}
	}
	return steps
}
