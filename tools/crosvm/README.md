# Windows Linux VM runtime

[Windows runtime](../../.github/workflows/windows-runtime.yml) builds the
Windows release ZIP. Run the workflow manually for unsigned test artifacts.
Users need only `bivouac-windows-amd64.zip` from the release.

## Build on Windows x64

Use PowerShell 7.4+, Git for Windows, Go, Python 3.12+ with pip, and rustup.
Choose a short, unused work path outside the checkout without spaces for
QEMU's configure script. Run from the repository root.

```powershell
$work = Join-Path $env:TEMP 'bivouac-build'
rustup toolchain install 1.88.0-x86_64-pc-windows-gnu --profile minimal --target x86_64-pc-windows-gnullvm --no-self-update
pwsh -NoProfile -File tools/crosvm/Build.ps1 -Work $work
go run ./tools/windows/package --out dist --runtime-dir "$work/stage"
pwsh -NoProfile -File tools/crosvm/Test-Bundle.ps1 -Work $work -Archive dist/bivouac-windows-amd64.zip
```

[Build.ps1](Build.ps1) pins the source revisions and tools. Use the GNU
host for build scripts and the LLVM/UCRT target for Crosvm. The MSVCRT
target crashes with this library set. [staged-libs.patch](staged-libs.patch)
requires preverified libraries during the frozen Cargo build and disables
the unused sandbox and audio build scripts that download debug libraries.
[msys2.json](msys2.json) pairs each UCRT package with its source archive
and lists the files to ship. Release builds use `-VerifySources` to check
the pinned MSYS2 archives. Publish `bivouac-windows-sources.txt` beside the
binary ZIP. The same index starts the bundled notices. Keep the linked
sources available while distributing binaries. Keep DLLs beside their
executables.

[build-qemu.py](build-qemu.py) builds only `qemu-img.exe` from the upstream
QEMU archive with the same LLVM and Meson as gfxstream. The tool allows
local raw and QCOW2 files, including zlib and Zstandard compression.

The CLI embeds the digest of the staged tools. Test the extracted ZIP
without development tools on PATH, then run
[`crosvm validate --exercise-gpu --exercise-recovery`](../../docs/crosvm.md#isolated-configuration)
in an isolated lab before deployment.

## Runtime contract

`windows-runtime.patch` adds loopback SSH forwarding, packet filtering
before Slirp, IPv6 and host loopback restrictions, Windows net/input/QCOW
fixes and `write-through` for writable disks. Older builds reject this
required block option. `gfxstream-windows.patch` fixes in-process mapping
lifetimes. Keep external blobs and fixed blob mapping disabled.
`public_ipv4.rs` is MIT licensed. A Go test checks its `RESERVED` list
against `netpolicy.Reserved()`.

The nine standalone policy tests require no VM or administrator privilege;
CI runs them on Linux:

```text
rustc --test --edition 2021 public_ipv4.rs -o policy-tests.exe
policy-tests.exe
```

The Go provider always supplies `BIVOUAC_SLIRP_POLICY=public-ipv4-v1` and the
canonical `BIVOUAC_SLIRP_HOST_PREFIXES` inventory. A missing, malformed or
unknown value panics before Slirp initialization, so no guest traffic reaches
host sockets. Only `BIVOUAC_SLIRP_POLICY=unfiltered-positive-control` runs the
patched binary unfiltered, for positive-control comparisons; the provider
strips any inherited value and never supplies it. Native loopback SSH
management requires `CROSVM_SLIRP_SSH_PORT`; no other host port forwarding is
added. Changing `public_ipv4.rs` requires rebuilding the runtime and pinning
its new digest.

Windows process containment follows Microsoft's
[atomic job assignment API](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute).
Do not regress to creating a live child and assigning its job afterward.
Networking and hostile-guest readiness limits are in
[`docs/crosvm.md`](../../docs/crosvm.md).
