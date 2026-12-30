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

## Build

For the signed Apple Silicon macOS bundle (host binary + pinned static
`bivouac-linux-arm64` helper + checksum), run `go run ./tools/macos/package`
from the repository root, extract `dist/bivouac-darwin-arm64.tar.gz` into a
private folder such as `~/.local/bivouac`, and run `./bivouac setup --plan`
then `./bivouac setup`. One `pool.toml` (`bivouac setup --export-pool pool.toml`)
can enroll both macOS and Windows hosts into the same GitHub runner pool.

For the experimental Windows x64 ZIP and checksum, run
`go run ./tools/windows/package` from the repository root. Extract the ZIP
into a private folder such as `%LOCALAPPDATA%\bivouac-bin`
and run `.\bivouac.exe setup --plan` in a normal PowerShell window.
[Windows setup](docs/operations.md#windows-host) accepts `--runners windows`,
`--runners linux` or `--runners both` (default). Windows-only needs no Linux
tools. The default Sandbox can reach the host and LAN.
Use it only for trusted jobs. Prefer `setup --windows hcs` for dedicated CI.
For fresh Ubuntu guests, [export a private kit](docs/operations.md#reuse-a-windows-pool-kit)
from a trusted pool member or build the ZIP with `--runtime-dir DIR` containing
[the Windows tools](tools/crosvm/README.md). The plain ZIP omits those tools.
Run `.\bivouac.exe setup` for guided choices or see
[unattended Windows setup](docs/operations.md#unattended-windows-setup).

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
