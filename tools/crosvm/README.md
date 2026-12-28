# Experimental Windows Crosvm runtime

`public_ipv4.rs` is the Bivouac packet admission module.
Its `RESERVED` list must match `netpolicy.Reserved()`, enforced by a Go test.
`windows-runtime.patch` applies to Crosvm
`b2c03d01cdee82e72707ec34c470805d5998ab5f` and includes loopback-only SSH
management forwarding, the pre-Slirp packet hook, IPv6/host-loopback disabling,
and the previously tested Windows net/input/QCOW portability fixes, plus a
`write-through` block option that opens writable disks with
`FILE_FLAG_WRITE_THROUGH`. The provider always passes it: deploy a runtime
built with this patch before a controller that requires it, because an older
runtime rejects the unknown option and no Linux guest boots. Copy the
module as `third_party/libslirp-rs/src/bivouac_public.rs` after applying the
patch. These source changes preserve Crosvm's upstream licensing; the new
module is MIT licensed. No third-party binary is redistributed here.

The tested runtime uses gfxstream
`f2a035a1d2cbc05f77c235b4ea6654f0c2610ae5` (ABI 0.1.2), rutabaga 0.1.80,
Vulkano 0.33 and libslirp 4.7.0. The guest uses matching Mesa 26.0.8 gfxstream.
Keep the native DLLs beside the executable and preserve their licence notices.
For a runtime-inclusive build, stage `runtime/crosvm.exe`,
`runtime/gfxstream_backend.dll` and `qemu/qemu-img.exe` with their other
DLLs and a top-level
`THIRD-PARTY-NOTICES.txt` under a separate directory. Include only tools
you have verified and can distribute. Pass that directory to
`go run ./tools/windows/package --runtime-dir DIR`. The packager prints the
runtime digest and pins it in the CLI. Keep the deployed bundle immutable.

Apply [gfxstream-windows.patch](gfxstream-windows.patch) to the pinned
gfxstream checkout. In-process mappings require the lifetime patch even when
the unpatched DLL passes compute and readback. Keep the GPU in the VMM
process with external blobs and fixed blob mapping disabled.

With LLVM-MinGW on PATH, set `CC=x86_64-w64-mingw32-clang`,
`CXX=x86_64-w64-mingw32-clang++` and `AR=llvm-ar`. From the gfxstream root run

```text
meson setup build --buildtype=release -Dlog-level=info -Dcpp_link_args=-static -Dstrip=true --wrap-mode=nodownload
ninja -C build
```

The ABI 0.1.2 renderer loads with the previous filtered executable. Rebuild
Crosvm with the updated Windows patch as well. It retains the resource when
WHPX cannot remove a mapping. Stage `build/host/libgfxstream_backend-0.dll`
as `gfxstream_backend.dll` beside the rebuilt executable in a new bundle.
Pin both files and run
[`crosvm validate --exercise-gpu --exercise-recovery`](../../docs/crosvm.md#isolated-configuration)
before switching the controller and bundle together.

The portable build used Rust 1.88.0, LLVM-MinGW 20261006 UCRT/Clang 23.1.3,
and `x86_64-pc-windows-gnullvm`. A GNU-host Rust toolchain can cross-build that
target. The [official target documentation](https://doc.rust-lang.org/rustc/platform-support/windows-gnullvm.html)
describes the UCRT/LLVM combination. The GNU/MSVCRT target linked against this
UCRT library bundle crashed before argument parsing and was not used.

```text
cargo build --target x86_64-pc-windows-gnullvm --release --locked --no-default-features --features gpu,gfxstream,whpx,balloon,vulkano,net,slirp,qcow --jobs 4
```

Set `GFXSTREAM_PATH` to the verified local gfxstream import-library directory;
set the target linker, `CC` and `CXX` to the portable LLVM tools. The Windows
build also needs real import libraries, not stubs: LLVM's SDK libraries cover
runtimeobject/shcore, and the pinned WinAPI dependency supplies sporder.
GNU-host build scripts need libgcc/libgcc_eh from GCC 16.2.0-5. The tested
[MSYS2 package](https://packages.msys2.org/packages/mingw-w64-x86_64-gcc)
archive has SHA-256
`97f6eb042afbb1d27237a4479ea444acb3d594789bba5e0182360d2c4b983b88`.
Stage these only in a private build directory. This records the tested manual
build prerequisites; a fully automated clean-room runtime build is still pending.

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
