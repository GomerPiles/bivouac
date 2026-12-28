package guestagent

const WindowsTaskName = "bivouac-guest-agent"
const WindowsRunnerTaskName = "bivouac-guest-runner"

// ValidWindowsUser restricts local image accounts to the manager's identifiers
// and the image factory's 20-character limit.
func ValidWindowsUser(s string) bool {
	if len(s) < 1 || len(s) > 20 || s[0] == '-' {
		return false
	}
	for _, r := range s {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
			return false
		}
	}
	return true
}

// TaskFacts contains only public predicates, never account identifiers or XML.
type TaskFacts struct {
	TaskSystem   bool   `json:"task_system"`
	TaskHighest  bool   `json:"task_highest"`
	TaskAction   bool   `json:"task_action"`
	TaskPriority uint32 `json:"task_priority"`
	TaskPolicy   bool   `json:"task_policy"`
	TaskSecurity bool   `json:"task_security"`
	// SecurityShape explains a refused descriptor without account identifiers:
	// "query" when it could not be read, "parse" when it was not SDDL, else the
	// owner kind, "protected" if set, "dacl=none" or each entry's kind (SY, BA,
	// principal P, other X), type, access mask and flags, or "ace=unreadable".
	SecurityShape string `json:"security_shape,omitempty"`
}

func (f TaskFacts) Valid() bool {
	return f.ValidDefinition() && f.TaskSecurity
}

func (f TaskFacts) ValidDefinition() bool {
	return f.TaskSystem && f.TaskHighest && f.TaskAction && f.TaskPriority == 4 && f.TaskPolicy
}

type InstallationFacts struct {
	AgentTask               TaskFacts `json:"agent_task"`
	OwnerTrusted            bool      `json:"owner_trusted"`
	ACLProtected            bool      `json:"acl_protected"`
	ACLExpected             bool      `json:"acl_expected"`
	RunnerTask              TaskFacts `json:"runner_task"`
	AutologonAccountMatches bool      `json:"autologon_account_matches"`
}

func (f InstallationFacts) Valid() bool {
	return f.AgentTask.Valid() && f.RunnerTask.Valid() && f.OwnerTrusted && f.ACLProtected && f.ACLExpected && f.AutologonAccountMatches
}
