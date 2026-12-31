#requires -Version 7.4
# Run in a fresh pwsh process. The build tree is never a runner home.
param(
    [Parameter(Mandatory)][string]$Work,
    [string]$Downloads,
    [switch]$VerifySources,
    [ValidateRange(1,16)][int]$Jobs = 3
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-StrictMode -Version Latest
$Work = [IO.Path]::GetFullPath($Work)
if (!$Downloads) { $Downloads = Join-Path $Work 'downloads' }
$Downloads = [IO.Path]::GetFullPath($Downloads)
$target = 'x86_64-pc-windows-gnullvm'
$rust = '1.88.0-x86_64-pc-windows-gnu'
$llvmName = 'llvm-mingw-20261006-ucrt-x86_64'
$llvm = Join-Path $Work $llvmName
$cv = Join-Path $Work 'crosvm'
$gfx = Join-Path $Work 'gfxstream'
$link = Join-Path $Work 'link'
$stage = Join-Path $Work 'stage'
$runtime = Join-Path $stage 'runtime'
$index = Join-Path $Work 'bivouac-windows-sources.txt'
$env:CARGO_TARGET_DIR = Join-Path $Work 'target'
$release = Join-Path $env:CARGO_TARGET_DIR "$target\release"
$deps = Join-Path $release 'deps'
$notices = Join-Path $stage 'THIRD-PARTY-NOTICES.txt'
$python = Get-Command python.exe -CommandType Application -All -ErrorAction SilentlyContinue |
    Where-Object { $_.Source -notlike '*\Microsoft\WindowsApps\python.exe' } |
    Select-Object -First 1 -ExpandProperty Source
if (!$python) { throw 'Install Python with pip and add its directory to PATH before building.' }
$tar = Join-Path $env:SystemRoot 'System32\tar.exe'
$env:PYTHONUTF8 = '1'
$env:PYTHONNOUSERSITE = '1'

function Get-VerifiedInput([string]$Url, [string]$Hash) {
    $path = Join-Path $Downloads ([IO.Path]::GetFileName($Url))
    if ((Test-Path -LiteralPath $path -PathType Leaf) -and (Get-FileHash -LiteralPath $path).Hash -eq $Hash) {
        return $path
    }
    $temp = Join-Path $Downloads ([IO.Path]::GetRandomFileName())
    try {
        curl.exe --proto '=https' --proto-redir '=https' -fsSL --retry 3 --max-time 600 -o $temp $Url
        if ((Get-FileHash -LiteralPath $temp).Hash -ne $Hash) {
            throw "Unexpected SHA-256 for $([IO.Path]::GetFileName($path))"
        }
        [IO.File]::Move($temp, $path, $true)
    } finally {
        [IO.File]::Delete($temp)
    }
    return $path
}

function Get-PinnedCheckout([string]$Path, [string]$Url, [string]$Commit) {
    git init -q $Path
    git -C $Path -c core.autocrlf=false fetch --depth=1 --no-tags $Url $Commit
    git -C $Path -c core.autocrlf=false checkout --quiet --detach $Commit
    if ((git -C $Path rev-parse HEAD) -ne $Commit) { throw "Incorrect revision for $Url" }
    $source = if ($Url.EndsWith('.git')) { "$($Url.Substring(0, $Url.Length - 4))/tree/$Commit" } else { "$Url/+/$Commit" }
    Add-Content -LiteralPath $index -Value $source
}

function Add-Notice([string]$Label, [string]$File) {
    $text = [IO.File]::ReadAllText($File)
    [IO.File]::AppendAllText($notices, [Environment]::NewLine + $Label + [Environment]::NewLine + $text + [Environment]::NewLine)
}

New-Item -ItemType Directory -Path $Work | Out-Null
New-Item -ItemType Directory -Path $Downloads -Force | Out-Null
New-Item -ItemType Directory -Path $link,$runtime,"$stage\qemu",$deps,"$Work\packages" | Out-Null
$revision = git -C $PSScriptRoot rev-parse HEAD
@"
Bivouac Windows runtime sources
Build instructions, package pins and patches
https://github.com/GomerPiles/bivouac/tree/$revision/tools/crosvm

LLVM-MinGW
https://github.com/mstorsjo/llvm-mingw/releases/tag/20261006

Crosvm, minijail and gfxstream
"@ | Set-Content -LiteralPath $index
Get-PinnedCheckout $cv 'https://chromium.googlesource.com/crosvm/crosvm' 'b2c03d01cdee82e72707ec34c470805d5998ab5f'
Get-PinnedCheckout "$cv\third_party\minijail" 'https://chromium.googlesource.com/chromiumos/platform/minijail' '7845d89927a82dbdcdee6276837cd0978f69ba19'
Get-PinnedCheckout $gfx 'https://github.com/google/gfxstream.git' 'f2a035a1d2cbc05f77c235b4ea6654f0c2610ae5'
git -C $cv apply "$PSScriptRoot\windows-runtime.patch" "$PSScriptRoot\staged-libs.patch"
Copy-Item -LiteralPath "$PSScriptRoot\public_ipv4.rs" -Destination "$cv\third_party\libslirp-rs\src\bivouac_public.rs"
git -C $gfx apply "$PSScriptRoot\gfxstream-windows.patch"
# Use Meson's own Python, since Windows need not provide a python3 alias.
$meson = Join-Path $gfx 'meson.build'
[IO.File]::WriteAllText($meson, [IO.File]::ReadAllText($meson).Replace("find_installation('python3')","find_installation()"))

$tool = Get-VerifiedInput "https://github.com/mstorsjo/llvm-mingw/releases/download/20261006/$llvmName.zip" '317492c456aa27ee607a5919f1d2d38dcdc1112516a24d0bf4b00d078f52d17a'
& $tar -xf $tool -C $Work
$gcc = Get-VerifiedInput 'https://repo.msys2.org/mingw/mingw64/mingw-w64-x86_64-gcc-16.2.0-5-any.pkg.tar.zst' '97f6eb042afbb1d27237a4479ea444acb3d594789bba5e0182360d2c4b983b88'
$gccLib = 'mingw64/lib/gcc/x86_64-w64-mingw32/16.2.0'
& $tar -xf $gcc -C $Work "$gccLib/libgcc.a" "$gccLib/libgcc_eh.a"
$sdk = Join-Path $llvm 'x86_64-w64-mingw32\lib'
Copy-Item -LiteralPath "$Work\$gccLib\libgcc.a","$Work\$gccLib\libgcc_eh.a" -Destination $sdk
Copy-Item -LiteralPath "$sdk\libruntimeobject.a" -Destination "$link\libwinapi_runtimeobject.a"
Copy-Item -LiteralPath "$sdk\libshcore.a" -Destination "$link\libwinapi_shcore.a"
Copy-Item -LiteralPath "$llvm\bin\libunwind.dll" -Destination $runtime
& $python -m pip install --disable-pip-version-check --no-deps --require-hashes -r "$PSScriptRoot\build-requirements.txt" --target "$Work\py"
$env:PYTHONPATH = "$Work\py"
$ninja = (Get-ChildItem -LiteralPath "$Work\py" -Filter ninja.exe -Recurse | Select-Object -First 1).FullName
$env:PATH = "$(Split-Path $ninja);$llvm\bin;$env:PATH"

$qemuVersion = '11.2.0'
$qemuUrl = "https://download.qemu.org/qemu-$qemuVersion.tar.xz"
$qemuHash = 'baae6eac4a6dbeffaff194e23f0fe7f72514480071bb2d0f0e9b70c3b4aaded5'
$qemu = Get-VerifiedInput $qemuUrl $qemuHash
Add-Content -LiteralPath $index -Value @(
    '', 'qemu-img.exe (QEMU, GPL-2.0, Windows build adjustments in build-qemu.py)',
    $qemuUrl, "SHA-256 $qemuHash"
)
Add-Content -LiteralPath $index -Value "`nMSYS2 source packages include the build recipes and patches."
$packages = Get-Content -Raw -LiteralPath "$PSScriptRoot\msys2.json" | ConvertFrom-Json
foreach ($pkg in $packages) {
    $archive = Get-VerifiedInput "https://repo.msys2.org/mingw/ucrt64/$($pkg.package)" $pkg.sha256
    $url = "https://repo.msys2.org/mingw/sources/$($pkg.source)"
    if ($VerifySources) { $null = Get-VerifiedInput $url $pkg.sourceSHA256 }
    Add-Content -LiteralPath $index -Value @(
        '', "$($pkg.package)  $($pkg.license)", ($pkg.files -join ', '), $url, "SHA-256 $($pkg.sourceSHA256)"
    )
    $members = @($pkg.files | ForEach-Object { "ucrt64/bin/$_" })
    $members += @(& $tar -tf $archive | Where-Object {
        $_ -match '^ucrt64/share/licenses/.+[^/]$|^ucrt64/lib/lib(slirp|glib-2\.0|intl|z|zstd)\.dll\.a$'
    })
    if ($pkg.files -match '^lib(glib-2\.0-0|pcre2-8-0|z-1|zstd)\.dll$') {
        $members += 'ucrt64/include/', 'ucrt64/lib/pkgconfig/'
    }
    if ($pkg.files -contains 'libglib-2.0-0.dll') { $members += 'ucrt64/lib/glib-2.0/include/' }
    & $tar -xf $archive -C "$Work\packages" @members
    foreach ($dir in $pkg.dirs) {
        foreach ($file in $pkg.files) {
            Copy-Item -LiteralPath "$Work\packages\ucrt64\bin\$file" -Destination "$stage\$dir"
        }
    }
}
Copy-Item -LiteralPath $index -Destination $notices
$msys = Join-Path $Work 'packages\ucrt64'
Copy-Item -LiteralPath "$msys\lib\libslirp.dll.a" -Destination "$deps\libslirp.lib"
Copy-Item -LiteralPath "$msys\lib\libglib-2.0.dll.a" -Destination $deps
Copy-Item -LiteralPath "$runtime\libslirp-0.dll" -Destination $deps

$env:CC = 'x86_64-w64-mingw32-clang'
$env:CXX = 'x86_64-w64-mingw32-clang++'
$env:AR = 'llvm-ar'
$pkgconf = Get-VerifiedInput 'https://repo.msys2.org/mingw/ucrt64/mingw-w64-ucrt-x86_64-pkgconf-1~3.0.9-1-any.pkg.tar.zst' '4ea9bdd77df366333b973771c2ec377e77a4354e60c16a4556af7d849494366f'
& $tar -xf $pkgconf -C "$Work\packages" ucrt64/bin/pkg-config.exe ucrt64/bin/libpkgconf-8.dll
& $python "$PSScriptRoot\build-qemu.py" $Work $qemu $Jobs
$imgSource = [IO.File]::ReadAllText("$Work\qemu-$qemuVersion\qemu-img.c")
Add-Content -LiteralPath $notices -Value $imgSource.Substring(0, $imgSource.IndexOf('*/') + 2)
foreach ($file in 'LICENSE','COPYING','COPYING.LIB') {
    Add-Notice "QEMU $file" "$Work\qemu-$qemuVersion\$file"
}

Set-Location -LiteralPath $gfx
& $python -m mesonbuild.mesonmain setup build --buildtype=release -Dlog-level=info -Dcpp_link_args=-static -Dstrip=true --wrap-mode=nodownload
& $ninja -C build -j $Jobs
Copy-Item -LiteralPath 'build\host\libgfxstream_backend-0.dll' -Destination "$runtime\gfxstream_backend.dll"
# Meson's import library embeds the versioned filename. Link against the installed name.
Set-Location -LiteralPath $link
gendef.exe "$runtime\gfxstream_backend.dll"
(Get-Content gfxstream_backend.def) -replace '^LIBRARY .*','LIBRARY gfxstream_backend.dll' | Set-Content gfxstream_backend.def -Encoding ascii
llvm-dlltool.exe -m i386:x86-64 -d gfxstream_backend.def -l libgfxstream_backend.a

Set-Location -LiteralPath $cv
$env:RUSTUP_TOOLCHAIN = $rust
$env:CARGO_TARGET_X86_64_PC_WINDOWS_GNULLVM_LINKER = $env:CC
$env:CC_x86_64_pc_windows_gnullvm = $env:CC
$env:CXX_x86_64_pc_windows_gnullvm = $env:CXX
$env:AR_x86_64_pc_windows_gnullvm = 'x86_64-w64-mingw32-ar'
$env:GFXSTREAM_PATH = $link
$features = 'gpu,gfxstream,whpx,balloon,vulkano,net,slirp,qcow'
if ((rustc --version) -notmatch '^rustc 1\.88\.0 ') { throw "Expected Rust $rust" }
$gnu = 'x86_64-pc-windows-gnu'
cargo fetch --locked --target $target --target $gnu
$metadata = cargo metadata --frozen --format-version 1 --filter-platform $target --no-default-features --features $features | ConvertFrom-Json -Depth 100
# The GNU host package supplies an import library missing from the UCRT target.
$hostMetadata = cargo metadata --frozen --format-version 1 --filter-platform $gnu --no-default-features --features $features | ConvertFrom-Json -Depth 100
$winapi = $hostMetadata.packages | Where-Object { $_.name -eq 'winapi-x86_64-pc-windows-gnu' -and $_.version -eq '0.4.0' }
Copy-Item -LiteralPath (Join-Path (Split-Path $winapi.manifest_path) 'lib\libwinapi_sporder.a') -Destination "$link\libsporder.a"
$cargoHome = $env:CARGO_HOME ?? (Join-Path $HOME '.cargo')
$env:CARGO_ENCODED_RUSTFLAGS = "--remap-path-prefix=$Work=build`u{1f}--remap-path-prefix=$cargoHome=cargo"
cargo build --target $target --release --frozen --no-default-features --features $features --jobs $Jobs
Copy-Item -LiteralPath "$release\crosvm.exe" -Destination $runtime

Add-Notice 'LLVM-MinGW and libunwind' "$llvm\LICENSE.TXT"
Get-ChildItem -LiteralPath "$msys\share\licenses" -Recurse -File | Sort-Object FullName | ForEach-Object {
    Add-Notice ([IO.Path]::GetRelativePath($Work,$_.FullName)) $_.FullName
}
$noticePattern = '^(LICENSE|LICENCE|COPYING|NOTICE|COPYRIGHT)'
foreach ($tree in @($cv,$gfx)) {
    Get-ChildItem -LiteralPath $tree -Recurse -File | Where-Object { $_.Name -match $noticePattern } | Sort-Object FullName | ForEach-Object {
        Add-Notice ([IO.Path]::GetRelativePath($Work,$_.FullName)) $_.FullName
    }
}
foreach ($crate in ($metadata.packages | Where-Object source | Sort-Object id)) {
    Add-Content -LiteralPath $notices -Value "$($crate.name) $($crate.version)  $($crate.license)"
    Get-ChildItem -LiteralPath (Split-Path $crate.manifest_path) -File | Where-Object { $_.Name -match $noticePattern } | Sort-Object Name | ForEach-Object {
        Add-Notice $_.Name $_.FullName
    }
}
