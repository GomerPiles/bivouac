// A runnable Windows update fixture. Only the installed copy sees the
// host's failure marker. The staging directory remains untouched.
package main

import (
	"fmt"
	"os"
	"path/filepath"
)

func main() {
	exe, err := os.Executable()
	if err != nil {
		panic(err)
	}
	dir := filepath.Dir(exe)
	version, err := os.ReadFile(filepath.Join(dir, "bivouac-linux-amd64"))
	if err != nil {
		panic(err)
	}
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println("bivouac", string(version))
		return
	}
	if len(os.Args) == 3 && os.Args[1] == "setup" && os.Args[2] == "--check-runtime" {
		if _, err := os.Stat(filepath.Join(dir, "reject-"+string(version))); os.IsNotExist(err) {
			return
		}
		fmt.Fprintln(os.Stderr, "fixture runtime failure")
	}
	os.Exit(1)
}
