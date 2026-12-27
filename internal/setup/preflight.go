package setup

// Check reports one host prerequisite without exposing local paths or identifiers.
type Check struct {
	Name, Detail string
	Blocked      bool
	repair       string
}
