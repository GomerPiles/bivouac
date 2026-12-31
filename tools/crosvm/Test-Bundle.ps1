#requires -Version 7.4
param(
    [Parameter(Mandatory)][string]$Work,
    [Parameter(Mandatory)][string]$Archive
)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true
Set-StrictMode -Version Latest
$Archive = (Resolve-Path -LiteralPath $Archive).Path
$Work = (Resolve-Path -LiteralPath $Work).Path
$bin = Join-Path $Work ([IO.Path]::GetRandomFileName())
$env:BIVOUAC_HOME = Join-Path $Work 'unused-home'
$env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
if ((Get-Content -LiteralPath "$Archive.sha256").Split(' ')[0] -ne (Get-FileHash -LiteralPath $Archive).Hash) {
    throw 'Windows ZIP checksum mismatch'
}
$sourcePath = Join-Path $Work 'bivouac-windows-sources.txt'
$index = [IO.File]::ReadAllText($sourcePath)
$packages = Get-Content -Raw -LiteralPath "$PSScriptRoot\msys2.json" | ConvertFrom-Json
foreach ($pkg in $packages) {
    $url = "https://repo.msys2.org/mingw/sources/$($pkg.source)"
    if ($pkg.source -cnotmatch '^mingw-w64-[a-zA-Z0-9._+~-]+\.src\.tar\.zst$' -or
        $pkg.sourceSHA256 -cnotmatch '^[0-9a-f]{64}$' -or
        !$index.Contains($pkg.package) -or !$index.Contains("$url$([Environment]::NewLine)SHA-256 $($pkg.sourceSHA256)")) {
        throw "Invalid source entry for $($pkg.package)"
    }
}
[IO.Compression.ZipFile]::ExtractToDirectory($Archive, $bin)
Set-Location -LiteralPath $bin
foreach ($line in Get-Content -LiteralPath SHA256SUMS) {
    $hash,$file = $line -split '  ',2
    if ((Get-FileHash -LiteralPath $file).Hash -ne $hash) { throw "Checksum mismatch for $file" }
}
if (!$index.Length -or !(Get-Content -Raw -LiteralPath THIRD-PARTY-NOTICES.txt).StartsWith($index, [StringComparison]::Ordinal)) {
    throw 'Source index missing from the packaged notices'
}
& .\bivouac.exe setup --check-runtime
if (Test-Path -LiteralPath $env:BIVOUAC_HOME) { throw 'Package verification wrote to the home' }

# Hosted Windows images may omit the WHP optional feature. Still check all
# imports against adjacent files and the OS, without the build toolchain on PATH.
$readobj = (Get-Item "$Work\llvm-mingw-*\bin\llvm-readobj.exe").FullName
$system = @(
    'advapi32.dll','avrt.dll','bcrypt.dll','bcryptprimitives.dll','crypt32.dll',
    'gdi32.dll','iphlpapi.dll','kernel32.dll','ncrypt.dll','ntdll.dll','ole32.dll',
    'secur32.dll','shell32.dll','user32.dll','winmm.dll','wldap32.dll','ws2_32.dll'
)
$whp = $true
foreach ($file in Get-ChildItem -LiteralPath $bin -Recurse -File) {
    if ($file.Extension -notin @('.dll','.exe')) { continue }
    foreach ($line in & $readobj --coff-imports $file.FullName) {
        if ($line -notmatch '^\s*Name: (.+\.dll)$') { continue }
        $dll = $Matches[1]
        if ($dll -like 'api-ms-*.dll') { continue }
        $present = Test-Path -LiteralPath "$env:SystemRoot\System32\$dll" -PathType Leaf
        if ($dll -in @('winhvplatform.dll','winhvemulation.dll')) {
            if (!$present) { $whp = $false }
            continue
        }
        if ($present -and $dll -in $system) { continue }
        if (!(Test-Path -LiteralPath (Join-Path $file.DirectoryName $dll) -PathType Leaf)) {
            throw "Unbundled dependency $dll for $($file.Name)"
        }
    }
}
$versions = @(Get-ChildItem -LiteralPath bivouac-runtime -Directory)
if ($versions.Count -ne 1 -or $versions[0].Name -notmatch '^[a-f0-9]{64}$') { throw 'Expected one versioned runtime' }
$runtime = $versions[0].FullName
if ($whp) {
    & "$runtime\runtime\crosvm.exe" version
} else {
    Write-Host 'No WHP system DLLs. Skipped Crosvm startup.'
}
$qemu = Join-Path $runtime 'qemu\qemu-img.exe'
& $qemu --version
& $qemu create -f raw base.raw 8M
& $qemu create -f qcow2 -o cluster_size=2M -F raw -b base.raw overlay.qcow2
$info = & $qemu info --output=json overlay.qcow2 | ConvertFrom-Json
if ($info.format -ne 'qcow2' -or $info.'backing-filename' -ne 'base.raw') { throw 'Unexpected QCOW2 overlay' }
& $qemu convert -f qcow2 -O raw -S 4k -m 1 overlay.qcow2 converted.raw
& $qemu compare -f qcow2 -F raw overlay.qcow2 converted.raw
