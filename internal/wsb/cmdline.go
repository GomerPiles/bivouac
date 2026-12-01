package wsb

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// cmd.exe's line limit; a guest program may pass its command line to cmd.
const maxCommandLine = 8191

// CommandLine quotes argv for CommandLineToArgvW, as syscall.EscapeArg does.
// wsb exec -c starts a process, not a shell. Arguments may not contain quotes,
// '%', '^' or redirection and pipe characters, so quoting stays trivial and no
// argument can expand a variable or redirect if a guest program hands it to cmd.
// argv[0] must be an absolute guest path to an .exe. Errors never contain the
// arguments.
func CommandLine(argv []string) (string, error) {
	if len(argv) == 0 {
		return "", errors.New("empty guest command")
	}
	if err := checkPath(argv[0]); err != nil {
		return "", fmt.Errorf("guest program path: %w", err)
	}
	if !strings.HasSuffix(strings.ToLower(argv[0]), ".exe") {
		return "", errors.New("guest program is not an .exe")
	}
	quoted := make([]string, len(argv))
	for i, arg := range argv {
		if arg == "" || !utf8.ValidString(arg) || strings.ContainsAny(arg, `"%^&|<>`) || strings.ContainsFunc(arg, unicode.IsControl) {
			return "", fmt.Errorf("guest argument %d is empty or has a forbidden character", i)
		}
		quoted[i] = quoteArg(arg)
	}
	line := strings.Join(quoted, " ")
	if len(line) > maxCommandLine {
		return "", errors.New("guest command line too long")
	}
	return line, nil
}

// quoteArg assumes arg holds no '"' or tab, so only backslashes before the
// closing quote need doubling.
func quoteArg(arg string) string {
	if !strings.Contains(arg, " ") {
		return arg
	}
	trailing := len(arg) - len(strings.TrimRight(arg, `\`))
	return `"` + arg + strings.Repeat(`\`, trailing) + `"`
}
