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

- `on` / `off` / `drain` / `stop` / `status`
- Windows [background controls](docs/operations.md#windows-background-controls) `start`, `shutdown`, `shutdown --force`, `restart`
- `run` (foreground daemon), `install` / `uninstall`
- [Automatic Actions runner updates](docs/operations.md#actions-runner-updates) and `runner status`, `update`, `pin`, `unpin`, `rollback`
- `doctor`, `config validate`, `secret set`, `image build` / `inspect` / `cleanup`, `vz import` / `list` / `cleanup`

## Build

For the experimental Windows x64 ZIP and checksum, run
`go run ./tools/windows/package` from the repository root. Extract the ZIP
into a private folder such as `%LOCALAPPDATA%\bivouac-bin`
and run `.\bivouac.exe setup --plan` in a normal PowerShell window.
[Windows setup](docs/operations.md#windows-host) shares one slot between
Windows and Linux. The default Sandbox can reach the host and LAN.
Use it only for trusted jobs. Prefer `setup --windows hcs` for dedicated CI.
For a fresh Ubuntu guest, build the ZIP with `--runtime-dir DIR` containing
[the Windows tools](tools/crosvm/README.md). A plain build omits those
tools and accepts a separately verified runtime or prepared Linux inputs.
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
