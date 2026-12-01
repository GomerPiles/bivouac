package wsb

import (
	"strings"
	"testing"
)

var commandLineCases = map[string]struct {
	argv []string
	want string
}{
	"plain":              {[]string{`C:\Windows\System32\cmd.exe`, "/c", "exit", "9"}, `C:\Windows\System32\cmd.exe /c exit 9`},
	"spaces":             {[]string{`C:\Program Files\bivouac\agent.EXE`, "run now", "x"}, `"C:\Program Files\bivouac\agent.EXE" "run now" x`},
	"inner backslashes":  {[]string{`C:\a.exe`, `C:\in box\file`}, `C:\a.exe "C:\in box\file"`},
	"trailing backslash": {[]string{`C:\a.exe`, `C:\out box\`}, `C:\a.exe "C:\out box\\"`},
	"two trailing":       {[]string{`C:\a.exe`, `a b\\`}, `C:\a.exe "a b\\\\"`},
	"unquoted trailing":  {[]string{`C:\a.exe`, `C:\out\`}, `C:\a.exe C:\out\`},
}

func TestCommandLineQuoting(t *testing.T) {
	for name, tc := range commandLineCases {
		t.Run(name, func(t *testing.T) {
			got, err := CommandLine(tc.argv)
			if err != nil || got != tc.want {
				t.Fatalf("got %q, %v", got, err)
			}
		})
	}
}

func TestCommandLineRefusals(t *testing.T) {
	exe := `C:\a.exe`
	for name, argv := range map[string][]string{
		"nil":              nil,
		"relative program": {"cmd.exe"},
		"not exe":          {`C:\a.bat`},
		"exe directory":    {`C:\a.exe\`},
		"program percent":  {`C:\%x%\a.exe`},
		"program dot dot":  {`C:\x\..\a.exe`},
		"unc program":      {`\\server\a.exe`},
		"empty argument":   {exe, ""},
		"quote":            {exe, `a"b`},
		"percent":          {exe, "%PATH%"},
		"caret":            {exe, "a^b"},
		"ampersand":        {exe, "a&b"},
		"pipe":             {exe, "a|b"},
		"less":             {exe, "a<b"},
		"greater":          {exe, "a>b"},
		"tab":              {exe, "a\tb"},
		"newline":          {exe, "a\nb"},
		"nul":              {exe, "a\x00b"},
		"invalid utf-8":    {exe, "a\xffb"},
		"too long":         {exe, strings.Repeat("a", maxCommandLine)},
	} {
		t.Run(name, func(t *testing.T) {
			if line, err := CommandLine(argv); err == nil {
				t.Fatalf("accepted %q", line)
			} else if len(argv) > 1 && argv[len(argv)-1] != "" && strings.Contains(err.Error(), argv[len(argv)-1]) {
				t.Fatal("error contains the argument")
			}
		})
	}
}
