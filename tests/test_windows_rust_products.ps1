# SPDX-License-Identifier: AGPL-3.0-or-later
# Verify the SDK libraries, their exports and CLI round trips.
#Requires -Version 7.2
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Products)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if (-not $IsWindows) { throw 'Native Windows is required' }
$productsRoot = (Resolve-Path -LiteralPath $Products).Path
$root = Split-Path $PSScriptRoot -Parent
$work = Join-Path ([IO.Path]::GetTempPath()) ('zupt-products-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$savedTmpdir = $env:TMPDIR
$env:TMPDIR = $work
Push-Location $work
try {
    # Inspect both PE images, not only execution on a provisioned build host.
    $systemDlls = @('advapi32.dll', 'bcrypt.dll', 'bcryptprimitives.dll',
        'crypt32.dll', 'kernel32.dll', 'msvcrt.dll', 'ntdll.dll', 'ole32.dll',
        'rpcrt4.dll', 'secur32.dll', 'shell32.dll', 'shlwapi.dll', 'user32.dll',
        'userenv.dll', 'version.dll', 'ws2_32.dll')
    foreach ($image in @('zupt.exe', 'zuptsdk.dll')) {
        $imports = & dumpbin.exe /NOLOGO /DEPENDENTS (Join-Path $productsRoot "bin/$image")
        if ($LASTEXITCODE -ne 0) { throw "$image dependency inspection failed: $LASTEXITCODE" }
        $imports | Set-Content -Encoding ascii (Join-Path $work "$image.imports.txt")
        $dependencies = @($imports | ForEach-Object {
            if ($_ -match '^\s+([A-Za-z0-9_.-]+\.dll)\s*$') { $Matches[1].ToLowerInvariant() }
        } | Sort-Object -Unique)
        if ($dependencies.Count -eq 0) { throw "$image has no inspectable dependencies" }
        foreach ($dependency in $dependencies) {
            if ($dependency -notin $systemDlls -and $dependency -notmatch '^api-ms-win-core-[a-z0-9-]+\.dll$') {
                throw "$image imports an unexpected or non-system runtime: $dependency"
            }
        }
    }
    $nativeLibraries = @(Get-Content -LiteralPath (Join-Path $productsRoot 'lib/native-static-libs.txt'))
    # Recreate the original name-only DEF with the native linker, then compare
    # its assigned ordinals against the current DLL one export at a time.
    $legacy = Join-Path $work 'legacy'
    New-Item -ItemType Directory -Path $legacy | Out-Null
    $legacyNames = @(Get-Content -LiteralPath (Join-Path $root 'sdk/zuptsdk.map') | ForEach-Object {
        if ($_ -cmatch '^\s*(zuptsdk_[a-z0-9_]+);\s*$' -and $Matches[1] -cne 'zuptsdk_implementation') {
            $Matches[1]
        }
    } | Sort-Object -CaseSensitive)
    $definition = Join-Path $legacy 'zuptsdk.def'
    @('LIBRARY zuptsdk', 'EXPORTS') + $legacyNames | Set-Content -Encoding ascii $definition
    $legacyDll = Join-Path $legacy 'zuptsdk.dll'
    $static = Join-Path $productsRoot 'lib/zuptsdk-static.lib'
    & link.exe /NOLOGO /DLL /MACHINE:X64 /INCREMENTAL:NO "/DEF:$definition" "/OUT:$legacyDll" $static @nativeLibraries
    if ($LASTEXITCODE -ne 0) { throw 'Could not recreate the legacy SDK export table' }
    function Get-ExportOrdinals([string]$dll) {
        $listing = & dumpbin.exe /NOLOGO /EXPORTS $dll
        if ($LASTEXITCODE -ne 0) { throw "Could not inspect SDK export ordinals in $dll" }
        foreach ($line in $listing) {
            if ($line -cmatch '^\s*(\d+)\s+[0-9A-Fa-f]+\s+[0-9A-Fa-f]+\s+(zuptsdk_\w+)\s*$') {
                "$($Matches[1]) $($Matches[2])"
            }
        }
    }
    $before = @(Get-ExportOrdinals $legacyDll)
    $after = @(Get-ExportOrdinals (Join-Path $productsRoot 'bin/zuptsdk.dll'))
    if ($before.Count -ne 55 -or $after -cnotcontains '56 zuptsdk_implementation' -or
        @(Compare-Object $before @($after -cne '56 zuptsdk_implementation') -CaseSensitive).Count -ne 0) {
        throw 'SDK DLL changed a legacy export ordinal or omitted its implementation export'
    }
    # The legacy export table above was linked from the static library. Load
    # the shipped DLL through its C ABI and check its implementation identity.
    $dll = Join-Path $productsRoot 'bin/zuptsdk.dll'
    $identity = & python -I -c "import ctypes, sys; f = ctypes.CDLL(sys.argv[1]).zuptsdk_implementation; f.restype = ctypes.c_char_p; print(f().decode())" $dll
    if ($LASTEXITCODE -ne 0 -or ($identity -join '') -cne 'Rust') { throw 'Shared SDK DLL did not report the Rust implementation' }
    $cli = Join-Path $productsRoot 'bin/zupt.exe'
    New-Item -ItemType Directory -Path 'input/nested' | Out-Null
    [IO.File]::WriteAllText((Join-Path $work 'input/nested/space ü.txt'), 'Native Windows Rust products')
    [IO.File]::WriteAllBytes((Join-Path $work 'input/empty'), [byte[]]@())
    [byte[]]$random = [Security.Cryptography.RandomNumberGenerator]::GetBytes(8192)
    [IO.File]::WriteAllBytes((Join-Path $work 'input/random'), $random)
    foreach ($mode in @('plain', 'password')) {
        $options = @()
        if ($mode -eq 'password') { $options = @('--password', 'fixture-only-password') }
        & $cli compress @options "$mode.zupt" input
        if ($LASTEXITCODE -ne 0) { throw "$mode compression failed: $LASTEXITCODE" }
        & $cli extract @options -o "restored-$mode" "$mode.zupt"
        if ($LASTEXITCODE -ne 0) { throw "$mode extraction failed: $LASTEXITCODE" }
        foreach ($name in @('nested/space ü.txt', 'empty', 'random')) {
            $before = (Get-FileHash -LiteralPath (Join-Path $work "input/$name")).Hash
            $after = (Get-FileHash -LiteralPath (Join-Path $work "restored-$mode/input/$name")).Hash
            if ($before -ne $after) { throw "$mode payload mismatch: $name" }
        }
    }
    & $cli test --password 'incorrect-fixture-password' password.zupt
    if ($LASTEXITCODE -eq 0) { throw 'Incorrect password accepted' }
    [byte[]]$corrupt = [IO.File]::ReadAllBytes((Join-Path $work 'plain.zupt'))
    $corrupt[0] = $corrupt[0] -bxor 255
    [IO.File]::WriteAllBytes((Join-Path $work 'corrupt.zupt'), $corrupt)
    & $cli test corrupt.zupt
    if ($LASTEXITCODE -eq 0) { throw 'Corrupt archive accepted' }
    Write-Host 'PASS: Windows Rust CLI and static/shared SDK products'
    # The two expected rejection checks above leave a nonzero native status.
    $global:LASTEXITCODE = 0
} finally {
    Pop-Location
    $env:TMPDIR = $savedTmpdir
}
