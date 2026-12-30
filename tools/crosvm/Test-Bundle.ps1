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
[IO.Compression.ZipFile]::ExtractToDirectory($Archive, $bin)
Set-Location -LiteralPath $bin
foreach ($line in Get-Content -LiteralPath SHA256SUMS) {
    $hash,$file = $line -split '  ',2
    if ((Get-FileHash -LiteralPath $file).Hash -ne $hash) { throw "Checksum mismatch for $file" }
}
if ((Get-Item THIRD-PARTY-NOTICES.txt).Length -eq 0) { throw 'No third-party notices' }
& .\bivouac.exe setup --check-runtime
if (Test-Path -LiteralPath $env:BIVOUAC_HOME) { throw 'Package verification wrote to the home' }

# Hosted Windows images may omit the WHP optional feature. Still check all
# imports against adjacent files and the OS, without the build toolchain on PATH.
$readobj = (Get-Item "$Work\llvm-mingw-*\bin\llvm-readobj.exe").FullName
$whp = $true
foreach ($file in Get-ChildItem -LiteralPath bivouac-runtime -Recurse -File) {
    foreach ($line in & $readobj --coff-imports $file.FullName) {
        if ($line -notmatch '^\s*Name: (.+\.dll)$') { continue }
        $dll = $Matches[1]
        if ($dll -like 'api-ms-*.dll' -or (Test-Path -LiteralPath "$env:SystemRoot\System32\$dll")) { continue }
        if ($dll -in @('winhvplatform.dll','winhvemulation.dll')) { $whp = $false; continue }
        if (!(Test-Path -LiteralPath (Join-Path $file.DirectoryName $dll))) { throw "Missing $dll for $($file.Name)" }
    }
}
if ($whp) {
    & .\bivouac-runtime\runtime\crosvm.exe version
} else {
    Write-Host 'No WHP system DLLs. Skipped Crosvm startup.'
}
$qemu = Join-Path $bin 'bivouac-runtime\qemu\qemu-img.exe'
& $qemu --version
& $qemu create -f raw base.raw 8M
& $qemu create -f qcow2 -o cluster_size=2M -F raw -b base.raw overlay.qcow2
$info = & $qemu info --output=json overlay.qcow2 | ConvertFrom-Json
if ($info.format -ne 'qcow2' -or $info.'backing-filename' -ne 'base.raw') { throw 'Unexpected QCOW2 overlay' }
& $qemu convert -f qcow2 -O raw -S 4k -m 1 overlay.qcow2 converted.raw
& $qemu compare -f qcow2 -F raw overlay.qcow2 converted.raw
