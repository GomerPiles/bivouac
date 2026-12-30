package imagefactory

import (
	"slices"
	"strings"

	"github.com/GomerPiles/bivouac/internal/pins"
)

const (
	microsoftSigner = "CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US"
	vcWorkload      = "Microsoft.VisualStudio.Workload.VCTools"
	toolPayloadArg  = "{payload}"
	toolMediaArg    = "{media}"
)

type tool struct {
	ToolRecord
	URL, File, Signer, License string
	MaxBytes                   int64
	DiskGB                     uint64
	guestTool
}

type ToolRecord struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	PayloadSHA256 string `json:"payload_sha256"`
	LayoutSHA256  string `json:"layout_sha256,omitempty"`
	LayoutBytes   uint64 `json:"layout_bytes,omitempty"`
	LayoutFiles   int    `json:"layout_files,omitempty"`
}

type toolOutcome struct {
	Name            string `json:"name"`
	ExitCode        int    `json:"exit_code"`
	RebootRequested bool   `json:"reboot_requested"`
}

type guestTool struct {
	Kind           string   `json:"kind"`
	InstallArgs    []string `json:"install_args"`
	ExitCodes      []int    `json:"exit_codes"`
	MachinePath    []string `json:"machine_path"`
	VerifyFile     string   `json:"verify_file"`
	VerifyArgs     []string `json:"verify_args"`
	VerifyVersion  string   `json:"verify_version"`
	InstallSeconds int      `json:"-"`
}

func vsComponentArgs() []string {
	return []string{"--add", vcWorkload, "--includeRecommended"}
}

func toolCatalog() []tool {
	wt := pins.Current().WindowsTools
	return []tool{
		{
			ToolRecord: ToolRecord{Name: "zstd", Version: wt.Zstd.Version, PayloadSHA256: wt.Zstd.SHA256},
			URL:        wt.Zstd.URL, File: "zstd.zip",
			License: "BSD-3-Clause OR GPL-2.0-only", MaxBytes: 4 << 20, DiskGB: 1,
			guestTool: guestTool{Kind: "zip", InstallArgs: []string{"zstd-v" + wt.Zstd.Version + "-win64", `C:\tools\zstd-` + wt.Zstd.Version}, ExitCodes: []int{0},
				MachinePath: []string{`C:\tools\zstd-` + wt.Zstd.Version}, VerifyFile: "zstd.exe", VerifyArgs: []string{"--version"}, VerifyVersion: "v" + wt.Zstd.Version, InstallSeconds: 60},
		},
		{
			ToolRecord: ToolRecord{Name: "git", Version: wt.Git.Version, PayloadSHA256: wt.Git.SHA256},
			URL:        wt.Git.URL, File: "git.exe",
			Signer: "CN=Johannes Schindelin, O=Johannes Schindelin, L=Bruehl, C=DE", License: "GPL-2.0-only and bundled licenses", MaxBytes: 128 << 20, DiskGB: 1,
			guestTool: guestTool{Kind: "exe", InstallArgs: []string{"/VERYSILENT", "/NORESTART", "/NOCANCEL", "/SP-", "/RESTARTEXITCODE=3010", "/LOADINF=" + toolMediaArg + "git.inf"}, ExitCodes: []int{0, 3010},
				MachinePath: []string{`C:\Program Files\Git\cmd`}, VerifyFile: "git.exe", VerifyArgs: []string{"--version"}, VerifyVersion: "git version " + wt.Git.Version, InstallSeconds: 180},
		},
		{
			ToolRecord: ToolRecord{Name: "powershell", Version: wt.PowerShell.Version, PayloadSHA256: wt.PowerShell.SHA256},
			URL:        wt.PowerShell.URL, File: "powershell.msi",
			Signer: microsoftSigner, License: "MIT", MaxBytes: 192 << 20, DiskGB: 1,
			guestTool: guestTool{Kind: "msi", InstallArgs: []string{"/i", toolPayloadArg, "/quiet", "/norestart", "ADD_PATH=1", "USE_MU=0", "ENABLE_MU=0"}, ExitCodes: []int{0, 3010},
				MachinePath: []string{`C:\Program Files\PowerShell\7`}, VerifyFile: "pwsh.exe", VerifyArgs: []string{"-v"}, VerifyVersion: "PowerShell " + wt.PowerShell.Version, InstallSeconds: 180},
		},
		{
			ToolRecord: ToolRecord{Name: "vs-buildtools", Version: wt.VSBuildTools.Version, PayloadSHA256: wt.VSBuildTools.SHA256},
			URL:        wt.VSBuildTools.URL,
			File:       "vs_BuildTools.exe", Signer: microsoftSigner, License: "Microsoft Visual Studio Build Tools license terms", MaxBytes: 16 << 20, DiskGB: 24,
			guestTool: guestTool{Kind: "vs-layout", InstallArgs: append([]string{"--noweb", "--quiet", "--wait", "--norestart", "--nocache",
				"--addProductLang", "en-US", "--installChannelUri", toolMediaArg + `VS\ChannelManifest.json`,
				"--channelUri", toolMediaArg + `VS\ChannelManifest.json`,
				"--installPath", `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools`}, vsComponentArgs()...), ExitCodes: []int{0, 3010},
				VerifyFile:    `C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe`,
				VerifyArgs:    []string{"-products", "Microsoft.VisualStudio.Product.BuildTools", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-format", "json"},
				VerifyVersion: wt.VSBuildTools.Version, InstallSeconds: 1800},
		},
	}
}

func selectedTools(names []string) []tool {
	var tools []tool
	for _, tool := range toolCatalog() {
		if slices.Contains(names, tool.Name) {
			tools = append(tools, tool)
		}
	}
	return tools
}

func validToolPayloadURL(raw string) bool {
	return strings.HasPrefix(raw, "https://") && !strings.ContainsAny(raw, "?#")
}
