# bivouac

Ephemeral GitHub Actions runners in disposable guests on personal machines.

Bivouac runs each CI job in a fresh guest and destroys it afterwards.
On macOS it uses Apple's Virtualization framework with Tart-format baselines.
Windows hosts use Windows Sandbox or HCS for Windows and Crosvm for Linux.
GitHub App credentials stay on the host.
The manager needs one binary, one config file, local state/logs, and secrets in
the OS credential store, alongside the selected VM engine and its prerequisites.
Run it in the foreground with `bivouac run`. Starting it at login is optional,
uninstalled by default, and available through setup or `bivouac install`.
Caching and command aliases are optional. Bivouac does not add itself to PATH.

CLI: `bivouac` (alias `biv`).

- Background controls: `start`, `shutdown`, `shutdown --force`, `restart`
- Mode & status: `on` / `off` / `drain` / `stop` / `status`
- Setup & pool sharing (macOS Apple Silicon & Windows x64): `setup`, `setup --plan`, `setup --export-pool FILE`, `setup --pool FILE`
- `run` (foreground daemon), `install` / `uninstall`
- [Automatic Actions runner updates](docs/operations.md#actions-runner-updates) and `runner status`, `update`, `pin`, `unpin`, `rollback`
- `doctor`, `config validate`, `secret set`, `image build` / `inspect` / `cleanup`, `vz import` / `list` / `cleanup`

## Windows x64 setup

Extract `bivouac-windows-amd64.zip` from [Releases](https://github.com/GomerPiles/bivouac/releases)
to a private folder such as `%LOCALAPPDATA%\bivouac-bin`. Keep the folder
contents together. The ZIP includes the Linux VM tools. No developer tools
or separate source download are needed. In a normal PowerShell window run

```powershell
.\bivouac.exe setup --plan
.\bivouac.exe setup
```

[Windows setup](docs/operations.md#windows-host) offers `--runners windows`,
`--runners linux` or `--runners both` (default). To join an existing pool,
add `--pool .\pool.toml` to both commands and supply the App key separately.
Only accept trusted jobs. The default Windows Sandbox can reach the host
and LAN. For dedicated CI see [HCS setup](docs/operations.md#hcs-setup).

## Build

For the signed Apple Silicon macOS bundle (host binary + pinned static
`bivouac-linux-arm64` helper + checksum), run `go run ./tools/macos/package`
from the repository root, extract `dist/bivouac-darwin-arm64.tar.gz` into a
private folder such as `~/.local/bivouac`, and run `./bivouac setup --plan`
then `./bivouac setup`. One `pool.toml` (`bivouac setup --export-pool pool.toml`)
can enroll both macOS and Windows hosts into the same GitHub runner pool.

For a Windows development ZIP without the Linux VM tools, run
`go run ./tools/windows/package`. To build the complete Windows download,
follow the [runtime build](tools/crosvm/README.md).

```bash
go build -o bin/bivouac ./cmd/bivouac
codesign --force --sign - --entitlements tools/macos/bivouac.entitlements bin/bivouac  # macOS
```

Real-host validation of the macOS provider (Apple silicon, local baseline with
the guest agent installed):

```bash
BIVOUAC_VZ_BASELINE=<vm> BIVOUAC_EXE=$PWD/bin/bivouac go test -tags integration -run TestRealGuest -v ./internal/provider/vz/
```

## Docs

- [design](docs/design.md): architecture, provider contract, lifecycle, security model, decisions
- [operations](docs/operations.md): GitHub App, install, validation, cutover, rollback
- [issues](https://github.com/GomerPiles/bivouac/issues): open and unverified work
- [AGENTS.md](AGENTS.md): conventions for contributors and agents

## License

MIT
