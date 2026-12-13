package imagefactory

import (
	"slices"
	"strings"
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
	return []tool{
		{
			ToolRecord: ToolRecord{Name: "zstd", Version: "1.5.7", PayloadSHA256: "acb4e8111511749dc7a3ebedca9b04190e37a17afeb73f55d4425dbf0b90fad9"},
			URL:        "https://github.com/meta/zstd/releases/download/v1.5.7/zstd-v1.5.7-win64.zip", File: "zstd.zip",
			License: "BSD-3-Clause OR GPL-2.0-only", MaxBytes: 4 << 20, DiskGB: 1,
			guestTool: guestTool{Kind: "zip", InstallArgs: []string{"zstd-v1.5.7-win64", `C:\tools\zstd-1.5.7`}, ExitCodes: []int{0},
				MachinePath: []string{`C:\tools\zstd-1.5.7`}, VerifyFile: "zstd.exe", VerifyArgs: []string{"--version"}, VerifyVersion: "v1.5.7", InstallSeconds: 60},
		},
		{
			ToolRecord: ToolRecord{Name: "git", Version: "2.56.1.windows.1", PayloadSHA256: "c330c72e10b408cc39994bfefdb63542b0d93d21699325c3e0bd874af8a5a559"},
			URL:        "https://github.com/git-for-windows/git/releases/download/v2.56.1.windows.1/Git-2.56.1-64-bit.exe", File: "git.exe",
			Signer: "CN=Johannes Schindelin, O=Johannes Schindelin, L=Bruehl, C=DE", License: "GPL-2.0-only and bundled licenses", MaxBytes: 128 << 20, DiskGB: 1,
			guestTool: guestTool{Kind: "exe", InstallArgs: []string{"/VERYSILENT", "/NORESTART", "/NOCANCEL", "/SP-", "/RESTARTEXITCODE=3010", "/LOADINF=" + toolMediaArg + "git.inf"}, ExitCodes: []int{0, 3010},
				MachinePath: []string{`C:\Program Files\Git\cmd`}, VerifyFile: "git.exe", VerifyArgs: []string{"--version"}, VerifyVersion: "git version 2.56.1.windows.1", InstallSeconds: 180},
		},
		{
			ToolRecord: ToolRecord{Name: "powershell", Version: "7.6.10", PayloadSHA256: "7d8daea48b450d4d62fcd1ac4d6faa7ac2db5e11aba5061ee81b7496adca8c07"},
			URL:        "https://github.com/PowerShell/PowerShell/releases/download/v7.6.10/PowerShell-7.6.10-win-x64.msi", File: "powershell.msi",
			Signer: microsoftSigner, License: "MIT", MaxBytes: 192 << 20, DiskGB: 1,
			guestTool: guestTool{Kind: "msi", InstallArgs: []string{"/i", toolPayloadArg, "/quiet", "/norestart", "ADD_PATH=1", "USE_MU=0", "ENABLE_MU=0"}, ExitCodes: []int{0, 3010},
				MachinePath: []string{`C:\Program Files\PowerShell\7`}, VerifyFile: "pwsh.exe", VerifyArgs: []string{"-v"}, VerifyVersion: "PowerShell 7.6.10", InstallSeconds: 180},
		},
		{
			ToolRecord: ToolRecord{Name: "vs-buildtools", Version: "17.14.46", PayloadSHA256: "c5d7560fc9ceb3a76a9acc4fa788067d1835fdc6ac07529f35ebce0627d2e712"},
			URL:        "https://download.visualstudio.microsoft.com/download/pr/b56fea77-2133-4e37-9404-fb00a1e401b8/c5d7560fc9ceb3a76a9acc4fa788067d1835fdc6ac07529f35ebce0627d2e712/vs_BuildTools.exe",
			File:       "vs_BuildTools.exe", Signer: microsoftSigner, License: "Microsoft Visual Studio Build Tools license terms", MaxBytes: 16 << 20, DiskGB: 24,
			guestTool: guestTool{Kind: "vs-layout", InstallArgs: append([]string{"--noweb", "--quiet", "--wait", "--norestart", "--nocache",
				"--addProductLang", "en-US", "--installChannelUri", toolMediaArg + `VS\ChannelManifest.json`,
				"--channelUri", toolMediaArg + `VS\ChannelManifest.json`,
				"--installPath", `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools`}, vsComponentArgs()...), ExitCodes: []int{0, 3010},
				VerifyFile:    `C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe`,
				VerifyArgs:    []string{"-products", "Microsoft.VisualStudio.Product.BuildTools", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-format", "json"},
				VerifyVersion: "17.14.37930.15", InstallSeconds: 1800},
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

func toolDiskBytes(tools []tool) uint64 {
	var bytes uint64
	for _, tool := range tools {
		bytes += tool.DiskGB << 30
	}
	return bytes
}

func validToolPayloadURL(raw string) bool {
	return strings.HasPrefix(raw, "https://") && !strings.ContainsAny(raw, "?#")
}
