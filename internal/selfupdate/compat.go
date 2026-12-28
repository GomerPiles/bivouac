package selfupdate

import "fmt"

// HostEnv captures the local binary and configured provider contracts so
// updates can report compatibility before draining.
type HostEnv struct {
	Platform          string // e.g. "darwin/arm64" or "windows/amd64"
	Version           string
	GuestAgentVersion int
	WindowsContract   int
	VZLinuxRecipe     string
	VZLinuxSourceSHA  string
	VZLinuxRunnerSHA  string
	HasMacOSVZ        bool
	HasLinuxVZ        bool
	HasHCS            bool
	HasCrosvm         bool
	VMHostInstalled   bool
}

// Compatibility summarizes whether a release can be applied cleanly without
// image rebuilds or coordinated service cutover.
type Compatibility struct {
	Compatible bool     `json:"compatible"`
	Breaking   []string `json:"breaking,omitempty"`
	Notices    []string `json:"notices,omitempty"`
}

// CheckCompatibility evaluates contract and companion changes against HostEnv.
func CheckCompatibility(target Manifest, env HostEnv) Compatibility {
	c := Compatibility{Compatible: true}
	asset, ok := target.Assets[env.Platform]
	if !ok {
		c.Compatible = false
		c.Breaking = append(c.Breaking, fmt.Sprintf("release %s does not include an asset for %s", target.Version, env.Platform))
		return c
	}

	if target.Contracts.GuestAgentVersion != env.GuestAgentVersion && (env.HasMacOSVZ || env.HasLinuxVZ) {
		c.Compatible = false
		c.Breaking = append(c.Breaking, fmt.Sprintf(
			"guest agent protocol changes (%d -> %d): macOS baselines require `guest macos install-agent` + re-import and Linux baselines require rebuild",
			env.GuestAgentVersion, target.Contracts.GuestAgentVersion,
		))
	}

	if target.Contracts.WindowsContract != env.WindowsContract && env.HasHCS {
		c.Compatible = false
		c.Breaking = append(c.Breaking, fmt.Sprintf(
			"Windows HCS contract changes (%d -> %d): manager, vmhost service, and HCS image must cut over together",
			env.WindowsContract, target.Contracts.WindowsContract,
		))
	}

	if env.HasLinuxVZ {
		recipeChanged := (target.Contracts.VZLinuxRecipe != "" && env.VZLinuxRecipe != "" && target.Contracts.VZLinuxRecipe != env.VZLinuxRecipe) ||
			(target.Contracts.VZLinuxSourceSHA256 != "" && env.VZLinuxSourceSHA != "" && target.Contracts.VZLinuxSourceSHA256 != env.VZLinuxSourceSHA) ||
			(target.Contracts.VZLinuxRunnerSHA256 != "" && env.VZLinuxRunnerSHA != "" && target.Contracts.VZLinuxRunnerSHA256 != env.VZLinuxRunnerSHA)
		if recipeChanged {
			c.Compatible = false
			c.Breaking = append(c.Breaking, "Linux VZ baseline recipe or bootstrap runner pin changed: existing factory baselines will be refused until rebuilt (`bivouac image build --replace`)")
		}
		if asset.LinuxHelperSHA256 != "" {
			c.Notices = append(c.Notices, "bundled Linux ARM64 helper will be updated; rebuild Linux VZ baselines if the helper hash changed")
		}
	}

	if env.HasCrosvm && asset.LinuxHelperSHA256 != "" {
		c.Notices = append(c.Notices, "bundled Linux AMD64 helper will be updated; Crosvm falls back to upload until prepared images are rebuilt")
	}

	if env.VMHostInstalled {
		c.Notices = append(c.Notices, "Windows VM host service is installed and requires an elevated stop-and-replace step")
	}

	return c
}
