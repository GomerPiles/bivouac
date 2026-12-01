package wsb

import (
	"encoding/xml"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Setting is a Windows Sandbox feature value. The empty value omits the
// element, which wsb treats as Default.
type Setting string

const (
	Default Setting = "Default"
	Enable  Setting = "Enable"
	Disable Setting = "Disable"
)

func (s Setting) valid() bool { return s == "" || s == Default || s == Enable || s == Disable }

// Config is the subset of the .wsb schema the provider uses.
type Config struct {
	Networking    Setting
	VGpu          Setting
	MemoryMB      int // 0 leaves the wsb default
	MappedFolders []MappedFolder
}

// MappedFolder field names match the schema so it marshals directly.
type MappedFolder struct {
	HostFolder    string
	SandboxFolder string
	ReadOnly      bool
}

const (
	minMemoryMB      = 2048
	maxMemoryMB      = 64 << 10
	maxMappedFolders = 8
	maxPath          = 260
)

type configuration struct {
	XMLName              xml.Name       `xml:"Configuration"`
	VGpu                 Setting        `xml:",omitempty"`
	Networking           Setting        `xml:",omitempty"`
	MappedFolders        *mappedFolders `xml:",omitempty"`
	AudioInput           Setting
	VideoInput           Setting
	PrinterRedirection   Setting
	ClipboardRedirection Setting
	MemoryInMB           int `xml:",omitempty"`
}

// A path-style "MappedFolders>MappedFolder" tag emits an empty parent.
type mappedFolders struct {
	MappedFolder []MappedFolder
}

// XML validates c and returns a single <Configuration> document. wsb ignores
// unknown elements and does not validate values, so this is the only check.
func (c Config) XML() (string, error) {
	if err := c.validate(); err != nil {
		return "", err
	}
	document := configuration{
		VGpu:                 c.VGpu,
		Networking:           c.Networking,
		AudioInput:           Disable,
		VideoInput:           Disable,
		PrinterRedirection:   Disable,
		ClipboardRedirection: Disable,
		MemoryInMB:           c.MemoryMB,
	}
	if len(c.MappedFolders) > 0 {
		document.MappedFolders = &mappedFolders{c.MappedFolders}
	}
	data, err := xml.Marshal(document)
	if err != nil {
		return "", errors.New("cannot encode sandbox configuration")
	}
	return string(data), nil
}

func (c Config) validate() error {
	if !c.Networking.valid() {
		return errors.New("invalid networking setting")
	}
	if !c.VGpu.valid() {
		return errors.New("invalid vGPU setting")
	}
	if c.MemoryMB != 0 && (c.MemoryMB < minMemoryMB || c.MemoryMB > maxMemoryMB) {
		return fmt.Errorf("memory must be 0 or %d..%d MB", minMemoryMB, maxMemoryMB)
	}
	if len(c.MappedFolders) > maxMappedFolders {
		return fmt.Errorf("at most %d mapped folders", maxMappedFolders)
	}
	for i, folder := range c.MappedFolders {
		if err := checkPath(folder.HostFolder); err != nil {
			return fmt.Errorf("mapped folder %d host path: %w", i, err)
		}
		if err := checkPath(folder.SandboxFolder); err != nil {
			return fmt.Errorf("mapped folder %d sandbox path: %w", i, err)
		}
		if len(folder.HostFolder) == 3 || len(folder.SandboxFolder) == 3 {
			return fmt.Errorf("mapped folder %d maps a drive root", i)
		}
		for _, earlier := range c.MappedFolders[:i] {
			if nested(earlier.SandboxFolder, folder.SandboxFolder) || nested(folder.SandboxFolder, earlier.SandboxFolder) {
				return fmt.Errorf("mapped folder %d sandbox path overlaps another", i)
			}
		}
	}
	return nil
}

// nested reports whether child equals parent or lies inside it.
func nested(parent, child string) bool {
	return len(child) >= len(parent) && strings.EqualFold(child[:len(parent)], parent) &&
		(len(child) == len(parent) || child[len(parent)] == '\\')
}

// checkPath accepts only canonical absolute drive paths (C:\ or C:\a\b) with
// Windows semantics on every build OS. wsb expands environment variables, so
// '%' is refused; ':' past the drive would name an alternate data stream.
// Errors never contain the path.
func checkPath(p string) error {
	if len(p) > maxPath {
		return errors.New("too long")
	}
	if len(p) < 3 || !isDriveLetter(p[0]) || p[1] != ':' || p[2] != '\\' {
		return errors.New("not an absolute drive path")
	}
	if !utf8.ValidString(p) || strings.ContainsAny(p[2:], `%/:*?"<>|`) || strings.ContainsFunc(p, unicode.IsControl) {
		return errors.New("forbidden character")
	}
	if len(p) == 3 {
		return nil
	}
	for segment := range strings.SplitSeq(p[3:], `\`) {
		// Windows strips trailing dots and spaces, so such segments ("." and
		// ".." included) alias other paths.
		if segment == "" || strings.HasSuffix(segment, ".") || strings.HasSuffix(segment, " ") {
			return errors.New("empty, relative or ambiguous segment")
		}
		if reservedName(segment) {
			return errors.New("reserved device name")
		}
	}
	return nil
}

// reservedName reports DOS device names, which Windows resolves in any
// directory and with any extension.
func reservedName(segment string) bool {
	stem, _, _ := strings.Cut(strings.ToUpper(segment), ".")
	stem = strings.TrimRight(stem, " ")
	switch stem {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	runes := []rune(stem)
	return len(runes) == 4 && (strings.HasPrefix(stem, "COM") || strings.HasPrefix(stem, "LPT")) &&
		strings.ContainsRune("0123456789¹²³", runes[3])
}

func isDriveLetter(b byte) bool { return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z' }
