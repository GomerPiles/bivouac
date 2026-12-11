// Package linux embeds the Linux guest units from their operator-facing sources.
package linux

import _ "embed"

//go:embed bivouac-guest-agent.service
var guestAgentUnit string

//go:embed bivouac-guest-clock.service
var guestClockUnit string

// GuestAgentUnit returns a private copy; recipes cannot mutate the embedded unit.
func GuestAgentUnit() []byte { return []byte(guestAgentUnit) }

// GuestClockUnit sets a directly booted guest's clock from the host.
func GuestClockUnit() []byte { return []byte(guestClockUnit) }
