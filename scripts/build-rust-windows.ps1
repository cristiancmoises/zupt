# SPDX-License-Identifier: AGPL-3.0-or-later
# Build from an x64 MSVC developer shell. OutputDirectory must be new.
#Requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [ValidateRange(1, 64)][int]$Jobs = 2
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'This build requires native Windows' }
if ($env:VSCMD_ARG_TGT_ARCH -notin @('x64', 'amd64')) {
    throw 'Use an x64 MSVC developer shell'
}
foreach ($variable in @('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS')) {
    if ([Environment]::GetEnvironmentVariable($variable)) {
        throw "Unset $variable for this controlled static-CRT product build"
    }
}
foreach ($tool in @('cargo', 'rustc', 'link.exe', 'dumpbin.exe')) {
    Get-Command $tool -CommandType Application -ErrorAction Stop | Out-Null
}
$root = Split-Path $PSScriptRoot -Parent
$output = [IO.Path]::GetFullPath($OutputDirectory)
$target = 'x86_64-pc-windows-msvc'
$toolchain = '+1.93.0'
$compiler = & rustc $toolchain -vV
if ($LASTEXITCODE -ne 0 -or $compiler -notcontains "host: $target") {
    throw 'The pinned Rust toolchain must have an x64 MSVC host'
}
New-Item -ItemType Directory -Path $output -ErrorAction Stop | Out-Null
$cargoTarget = Join-Path $output 'build'
$bin = Join-Path $output 'bin'
$lib = Join-Path $output 'lib'
$include = Join-Path $output 'include'
foreach ($directory in @($bin, $lib, $include)) {
    New-Item -ItemType Directory -Path $directory | Out-Null
}
Push-Location $root
try {
    # Match /MT C consumers and avoid requiring a redistributable CRT DLL.
    # Cargo's encoded form takes precedence over target-specific configuration.
    $env:CARGO_ENCODED_RUSTFLAGS = '-Ctarget-feature=+crt-static'
    $common = @('--locked', '--offline', '--release', '--target', $target,
        '--target-dir', $cargoTarget, '--jobs', "$Jobs")
    & cargo $toolchain build @common --manifest-path rust/format/Cargo.toml --bin zupt
    if ($LASTEXITCODE -ne 0) { throw "CLI build failed: $LASTEXITCODE" }
    $buildOutput = & cargo $toolchain rustc @common --manifest-path rust/sdk/Cargo.toml --lib -- --print native-static-libs 2>&1
    $buildStatus = $LASTEXITCODE
    $buildOutput | Tee-Object -FilePath (Join-Path $output 'sdk-build.log') | Write-Host
    if ($buildStatus -ne 0) { throw "SDK build failed: $buildStatus" }
    $notes = @($buildOutput | ForEach-Object { $_.ToString() } |
        Select-String '^note: native-static-libs: (.+)$')
    if ($notes.Count -ne 1) { throw 'Expected one native library list from rustc' }
    $nativeLibraries = @($notes[0].Matches[0].Groups[1].Value -split '\s+')
    foreach ($library in $nativeLibraries) {
        # Rust 1.93 selects its static CRT with this linker directive.
        if ($library -notmatch '^[A-Za-z0-9_.-]+\.lib$' -and $library -cne '/defaultlib:libcmt') {
            throw 'Unexpected system library argument from rustc'
        }
    }
    $nativeLibraries | Set-Content -Encoding ascii (Join-Path $lib 'native-static-libs.txt')
    $release = Join-Path $cargoTarget "$target/release"
    Copy-Item -LiteralPath (Join-Path $release 'zupt.exe') -Destination $bin
    # Keep static and import libraries distinct for C consumers.
    $static = Join-Path $lib 'zuptsdk-static.lib'
    Copy-Item -LiteralPath (Join-Path $release 'zuptsdk.lib') -Destination $static
    Copy-Item -LiteralPath (Join-Path $root 'sdk/include/zuptsdk.h') -Destination $include

    $symbols = @(Get-Content -LiteralPath 'sdk/zuptsdk.map' | ForEach-Object {
        if ($_ -cmatch '^\s*(zuptsdk_[a-z0-9_]+);\s*$') { $Matches[1] }
    } | Sort-Object -CaseSensitive)
    if ($symbols.Count -ne 56) { throw 'Unexpected SDK v1 export contract' }
    $definition = Join-Path $lib 'zuptsdk.def'
    # Pin every ordinal, since a lone explicit ordinal can shift the DLL's base.
    [string[]]$legacy = @($symbols -cne 'zuptsdk_implementation')
    [Array]::Sort($legacy, [StringComparer]::Ordinal)
    $byOrdinal = @($legacy) + 'zuptsdk_implementation'
    $entries = for ($i = 0; $i -lt $byOrdinal.Count; $i++) {
        '{0} @{1}' -f $byOrdinal[$i], ($i + 1)
    }
    @('LIBRARY zuptsdk', 'EXPORTS') + $entries | Set-Content -Encoding ascii $definition
    $dll = Join-Path $bin 'zuptsdk.dll'
    $import = Join-Path $lib 'zuptsdk.lib'
    & link.exe /NOLOGO /DLL /MACHINE:X64 /INCREMENTAL:NO "/DEF:$definition" "/OUT:$dll" "/IMPLIB:$import" $static @nativeLibraries
    if ($LASTEXITCODE -ne 0) { throw "SDK DLL link failed: $LASTEXITCODE" }
    $exports = & dumpbin.exe /NOLOGO /EXPORTS $dll
    if ($LASTEXITCODE -ne 0) { throw "SDK export inspection failed: $LASTEXITCODE" }
    $exports | Set-Content -Encoding ascii (Join-Path $output 'sdk-exports.log')
    $actual = @($exports | ForEach-Object {
        if ($_ -match '^\s*\d+\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+(\S+)') { $Matches[1] }
    } | Sort-Object -CaseSensitive)
    if ($actual.Count -ne $symbols.Count -or
        @(Compare-Object $symbols $actual -CaseSensitive).Count -ne 0) {
        throw 'SDK DLL exports differ from the public v1 contract'
    }
    & (Join-Path $bin 'zupt.exe') version
    if ($LASTEXITCODE -ne 0) { throw "CLI version check failed: $LASTEXITCODE" }
    Write-Host "Built Rust Windows CLI, static SDK and DLL with $($actual.Count) public exports in $output"
} finally {
    $env:CARGO_ENCODED_RUSTFLAGS = $null
    Pop-Location
}
