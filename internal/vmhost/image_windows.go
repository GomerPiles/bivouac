//go:build windows

package vmhost

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/GomerPiles/bivouac/internal/guestagent"
	"github.com/GomerPiles/bivouac/internal/winhost"
)

// SetupImage accepts only images whose protected manifest supplies the
// current agent contract and both fields required by the manager.
func SetupImage(path string) bool {
	contract, guest := imageFacts(path, winhost.CheckProtected)
	return contract == guestagent.WindowsContract && guest.Name != "" && guest.User != ""
}

// Missing, unprotected, malformed and legacy manifests all report contract 0.
// The serving host can read protected image directories; the manager cannot.
func imageFacts(image string, check func(string) error) (int, ImageGuest) {
	path := filepath.Join(filepath.Dir(image), "manifest.json")
	if check(filepath.Dir(image)) != nil || check(image) != nil || check(path) != nil {
		return 0, ImageGuest{}
	}
	f, err := os.Open(path)
	if err != nil {
		return 0, ImageGuest{}
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65536 {
		return 0, ImageGuest{}
	}
	var manifest struct {
		ImageGuest
		WindowsContract         int                  `json:"windows_contract"`
		Output                  string               `json:"output"`
		AgentTask               guestagent.TaskFacts `json:"agent_task"`
		RunnerTask              guestagent.TaskFacts `json:"runner_task"`
		AutologonAccountMatches bool                 `json:"autologon_account_matches"`
	}
	d := json.NewDecoder(io.LimitReader(f, 65537))
	if d.Decode(&manifest) != nil || d.Decode(new(any)) != io.EOF || !strings.EqualFold(manifest.Output, image) || manifest.WindowsContract < 1 || !manifest.AgentTask.Valid() || !manifest.RunnerTask.Valid() || !manifest.AutologonAccountMatches {
		return 0, ImageGuest{}
	}
	if !imageName.MatchString(manifest.Name) || len(manifest.Name) > 15 || !imageName.MatchString(manifest.User) || len(manifest.User) > 31 {
		return manifest.WindowsContract, ImageGuest{}
	}
	return manifest.WindowsContract, manifest.ImageGuest
}
