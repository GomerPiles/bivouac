package wsb

import (
	"strings"
	"testing"
)

func TestConfigXMLGolden(t *testing.T) {
	for name, tc := range map[string]struct {
		config Config
		want   string
	}{
		"representative": {
			config: Config{
				Networking: Disable,
				VGpu:       Disable,
				MemoryMB:   4096,
				MappedFolders: []MappedFolder{
					{HostFolder: `C:\stage\a&b'c`, SandboxFolder: `C:\bivouac\inbox`, ReadOnly: true},
					{HostFolder: `d:\out box`, SandboxFolder: `C:\bivouac\outbox`},
				},
			},
			want: `<Configuration><VGpu>Disable</VGpu><Networking>Disable</Networking><MappedFolders>` +
				`<MappedFolder><HostFolder>C:\stage\a&amp;b&#39;c</HostFolder><SandboxFolder>C:\bivouac\inbox</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder>` +
				`<MappedFolder><HostFolder>d:\out box</HostFolder><SandboxFolder>C:\bivouac\outbox</SandboxFolder><ReadOnly>false</ReadOnly></MappedFolder>` +
				`</MappedFolders><AudioInput>Disable</AudioInput><VideoInput>Disable</VideoInput><PrinterRedirection>Disable</PrinterRedirection>` +
				`<ClipboardRedirection>Disable</ClipboardRedirection><MemoryInMB>4096</MemoryInMB></Configuration>`,
		},
		"defaults omitted": {
			want: `<Configuration><AudioInput>Disable</AudioInput><VideoInput>Disable</VideoInput>` +
				`<PrinterRedirection>Disable</PrinterRedirection><ClipboardRedirection>Disable</ClipboardRedirection></Configuration>`,
		},
		"explicit default": {
			config: Config{Networking: Default, VGpu: Enable, MemoryMB: maxMemoryMB, MappedFolders: []MappedFolder{{HostFolder: `E:\e`, SandboxFolder: `C:\e`, ReadOnly: true}}},
			want: `<Configuration><VGpu>Enable</VGpu><Networking>Default</Networking><MappedFolders><MappedFolder><HostFolder>E:\e</HostFolder>` +
				`<SandboxFolder>C:\e</SandboxFolder><ReadOnly>true</ReadOnly></MappedFolder></MappedFolders><AudioInput>Disable</AudioInput>` +
				`<VideoInput>Disable</VideoInput><PrinterRedirection>Disable</PrinterRedirection><ClipboardRedirection>Disable</ClipboardRedirection>` +
				`<MemoryInMB>65536</MemoryInMB></Configuration>`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := tc.config.XML()
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}

func TestConfigRefusals(t *testing.T) {
	folder := func(host, sandbox string) Config {
		return Config{MappedFolders: []MappedFolder{{HostFolder: host, SandboxFolder: sandbox}}}
	}
	many := Config{}
	for i := range maxMappedFolders + 1 {
		many.MappedFolders = append(many.MappedFolders, MappedFolder{HostFolder: `C:\h`, SandboxFolder: `C:\s` + strings.Repeat("x", i+1)})
	}
	cases := map[string]Config{
		"networking value":     {Networking: "Enabled"},
		"vGPU case":            {VGpu: "enable"},
		"memory negative":      {MemoryMB: -1},
		"memory too small":     {MemoryMB: minMemoryMB - 1},
		"memory too large":     {MemoryMB: maxMemoryMB + 1},
		"too many folders":     many,
		"sandbox drive root":   folder(`C:\h`, `C:\`),
		"host drive root":      folder(`C:\`, `C:\s`),
		"sandbox nested":       {MappedFolders: []MappedFolder{{HostFolder: `C:\a`, SandboxFolder: `C:\Box`, ReadOnly: true}, {HostFolder: `C:\b`, SandboxFolder: `c:\box\out`}}},
		"sandbox in later":     {MappedFolders: []MappedFolder{{HostFolder: `C:\a`, SandboxFolder: `C:\box\in`}, {HostFolder: `C:\b`, SandboxFolder: `C:\box`}}},
		"sandbox not unique":   {MappedFolders: []MappedFolder{{HostFolder: `C:\a`, SandboxFolder: `C:\Box`}, {HostFolder: `C:\b`, SandboxFolder: `c:\box`}}},
		"sandbox path invalid": folder(`C:\h`, `C:\a\..\b`),
	}
	for name, path := range map[string]string{
		"empty":             ``,
		"relative":          `stage`,
		"drive relative":    `C:stage`,
		"rooted no drive":   `\stage`,
		"non-letter drive":  `1:\stage`,
		"forward slash":     `C:/stage`,
		"mixed slash":       `C:\a/b`,
		"percent":           `C:\%TEMP%\x`,
		"dot dot":           `C:\a\..\b`,
		"dot":               `C:\a\.\b`,
		"final dot":         `C:\a\.`,
		"trailing dot":      `C:\a\b.`,
		"trailing space":    `C:\a\b `,
		"trailing slash":    `C:\a\`,
		"empty segment":     `C:\a\\b`,
		"unc":               `\\server\share\x`,
		"device":            `\\.\pipe\x`,
		"verbatim":          `\\?\C:\x`,
		"control":           "C:\\a\x01b",
		"newline":           "C:\\a\nb",
		"invalid utf-8":     "C:\\a\xffb",
		"too long":          `C:\` + strings.Repeat("a", maxPath),
		"device in segment": `C:\\?\x`,
		"stream":            `C:\a:b`,
		"wildcard":          `C:\a*`,
		"question":          `C:\a?`,
		"pipe":              `C:\a|b`,
		"reserved":          `C:\x\NUL`,
		"reserved with ext": `C:\x\con.txt`,
		"reserved spaced":   `C:\x\NUL .txt`,
		"reserved port":     `C:\x\Com1`,
		"reserved super":    `C:\x\LPT¹`,
	} {
		cases["host "+name] = folder(path, `C:\s`)
		cases["sandbox "+name] = folder(`C:\h`, path)
	}
	for name, config := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := config.XML(); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
