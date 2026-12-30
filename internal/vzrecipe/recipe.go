// Package vzrecipe owns immutable public inputs for the Linux VZ image factory.
// Registry returns fresh values; config preparation uses only DefaultName.
package vzrecipe

import (
	"errors"
	"time"

	"github.com/GomerPiles/bivouac/internal/pins"
)

const DefaultName = "ubuntu-24.04-arm64-vz-runner"
const GiB int64 = 1 << 30

type Input struct {
	URLs   []string
	SHA256 string
	Size   int64
}
type Recipe struct {
	Name                          string
	DefaultBaseline               string
	Source                        Input
	Runner                        Input
	DiskGB, CPU, MemoryGB         int
	ProvisionTimeout, GateTimeout time.Duration
}

func Registry() []Recipe {
	p := pins.Current()
	u := p.UbuntuNobleARM64
	r := p.ActionsRunner.LinuxARM64
	return []Recipe{{
		Name: DefaultName, DefaultBaseline: DefaultName,
		Source: Input{URLs: u.URLs(), SHA256: u.SHA256, Size: u.Size},
		Runner: Input{URLs: []string{r.URL("linux-arm64")}, SHA256: r.SHA256, Size: r.Size},
		DiskGB: 64, CPU: 4, MemoryGB: 4, ProvisionTimeout: 45 * time.Minute, GateTimeout: 10 * time.Minute,
	}}
}
func Lookup(name string) (Recipe, error) {
	for _, r := range Registry() {
		if r.Name == name {
			return r, nil
		}
	}
	return Recipe{}, errors.New("unknown Linux VZ baseline recipe")
}
func DiskBytes(gb int) (int64, error) {
	if gb < 16 || gb > 512 {
		return 0, errors.New("baseline disk must be 16..512 GiB")
	}
	return int64(gb) * GiB, nil
}
