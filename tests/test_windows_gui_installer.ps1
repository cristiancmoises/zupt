# SPDX-License-Identifier: AGPL-3.0-or-later
# Install the real Inno product only on a fresh hosted Windows test runner.
#Requires -Version 7.2
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Installer,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$InstallerSha256,
    [Parameter(Mandatory)][string]$PrerequisiteTestInstaller,
    [Parameter(Mandatory)][ValidatePattern('^[a-fA-F0-9]{64}$')][string]$PrerequisiteTestInstallerSha256,
    [Parameter(Mandatory)][string]$RuntimeNotices
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not $IsWindows -or $env:GITHUB_ACTIONS -ne 'true' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') {
    throw 'This installer check requires an ephemeral GitHub-hosted Windows runner'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not [Security.Principal.WindowsPrincipal]::new($identity).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'The hosted installer check requires the existing administrative runner token'
}
$installerPath = (Get-Item -LiteralPath $Installer -ErrorAction Stop).FullName
$prerequisiteInstallerPath = (Get-Item -LiteralPath $PrerequisiteTestInstaller -ErrorAction Stop).FullName
$runnerRoot = [IO.Path]::TrimEndingDirectorySeparator((Get-Item -LiteralPath $env:RUNNER_TEMP).FullName)
function Assert-RunnerArtifact([string]$Path) {
    $item = Get-Item -LiteralPath $Path
    if ($item.PSIsContainer -or -not $item.FullName.StartsWith(
        $runnerRoot + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Executable must be in the hosted runner temporary build directory'
    }
    while ($null -ne $item) {
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw 'Runner artifact path contains a reparse point'
        }
        if ($item.FullName.Equals($runnerRoot, [StringComparison]::OrdinalIgnoreCase)) { return }
        if ($item -is [IO.FileInfo]) { $item = $item.Directory } else { $item = $item.Parent }
    }
    throw 'Runner artifact path does not resolve within the expected root'
}
Assert-RunnerArtifact $installerPath
Assert-RunnerArtifact $prerequisiteInstallerPath
$noticeRoot = (Get-Item -LiteralPath $RuntimeNotices -ErrorAction Stop).FullName
$root = (Get-Item -LiteralPath (Join-Path $PSScriptRoot '..')).FullName
$header = [IO.File]::ReadAllText((Join-Path $root 'include/zupt.h'))
if ($header -notmatch '(?m)^#define ZUPT_VERSION_STRING "([0-9.]+)"\s*$') {
    throw 'Could not read the version from the public header'
}
$version = $Matches[1]
if ([IO.Path]::GetFileName($installerPath) -cne "ZUPT-Setup-$version.exe") {
    throw 'Installer filename differs from the source version'
}
$id = '{59AD35E4-1860-445D-8E89-4563DB9ED4E2}_is1'
$uninstall = "Software\Microsoft\Windows\CurrentVersion\Uninstall\$id"
foreach ($key in @("HKLM:\$uninstall", "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\$id",
                    "HKCU:\$uninstall", 'HKCU:\Software\Classes\.zupt', 'HKCU:\Software\Classes\ZUPT.Archive')) {
    if (Test-Path -LiteralPath $key) { throw 'A pre-existing ZUPT installation or association was found' }
}
$work = Join-Path $runnerRoot ('zupt-inno-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work -ErrorAction Stop | Out-Null
$app = Join-Path $work 'ZUPT Installed'
$gui = Join-Path $app 'zupt-gui.exe'
$cli = Join-Path $app 'zupt.exe'

function Invoke-CheckedProcess([string]$Executable, [string[]]$Arguments, [bool]$Runtime, [int]$Seconds,
    [int]$ExpectedExitCode = 0) {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $Executable
    $info.WorkingDirectory = $work
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    foreach ($argValue in $Arguments) { $info.ArgumentList.Add($argValue) }
    if ($Runtime) {
        foreach ($name in @($info.Environment.Keys)) {
            if ($name -match '^(?:QT_|QML|ZUPT_|VAPTVUPT_)') { [void]$info.Environment.Remove($name) }
        }
        $info.Environment['PATH'] = "$app;$env:SystemRoot\System32;$env:SystemRoot"
        $info.Environment['QT_QPA_PLATFORM'] = 'offscreen'
        $info.Environment['QT_QUICK_BACKEND'] = 'software'
        $info.Environment['QML_DISABLE_DISK_CACHE'] = '1'
    }
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $info
    try {
        if (-not $process.Start()) { throw 'Failed to start the installed-product check' }
        $stdout = $process.StandardOutput.ReadToEndAsync()
        $stderr = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(1000 * $Seconds)) {
            $process.Kill($true)
            [void]$process.WaitForExit(5000)
            throw "$([IO.Path]::GetFileName($Executable)) exceeded the test deadline"
        }
        if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdout, $stderr), 5000)) {
            throw 'Installed product output pipes did not close'
        }
        if ($process.ExitCode -ne $ExpectedExitCode) {
            throw "$([IO.Path]::GetFileName($Executable)) exited with code $($process.ExitCode), expected $ExpectedExitCode"
        }
        return $stdout.Result + $stderr.Result
    } finally { $process.Dispose() }
}

function Assert-SameFile([string]$Expected, [string]$Actual) {
    if ((Get-FileHash -LiteralPath $Expected -Algorithm SHA256).Hash -cne
        (Get-FileHash -LiteralPath $Actual -Algorithm SHA256).Hash) {
        throw "Installed bytes differ for $([IO.Path]::GetFileName($Actual))"
    }
}

function Assert-TreeMatches([string]$ExpectedRoot, [string]$ActualRoot) {
    $expectedFiles = @(Get-ChildItem -LiteralPath $ExpectedRoot -Force -File -Recurse | Sort-Object FullName -CaseSensitive)
    $actualFiles = @(Get-ChildItem -LiteralPath $ActualRoot -Force -File -Recurse | Sort-Object FullName -CaseSensitive)
    if ($expectedFiles.Count -ne $actualFiles.Count) {
        throw "Installed Qt license file count differs: expected $($expectedFiles.Count), found $($actualFiles.Count)"
    }
    for ($index = 0; $index -lt $expectedFiles.Count; $index++) {
        $expectedRelative = [IO.Path]::GetRelativePath($ExpectedRoot, $expectedFiles[$index].FullName)
        $actualRelative = [IO.Path]::GetRelativePath($ActualRoot, $actualFiles[$index].FullName)
        if ($expectedRelative -cne $actualRelative) {
            throw "Installed Qt license path differs: expected $expectedRelative, found $actualRelative"
        }
        Assert-SameFile $expectedFiles[$index].FullName $actualFiles[$index].FullName
    }
}

$setupSucceeded = $false
try {
    $runtimeKey = 'HKLM:\SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64'
    $runtime = Get-ItemProperty -LiteralPath $runtimeKey -ErrorAction Stop
    $runtimeVersionText = [string]$runtime.Version
    if ($runtime.Installed -ne 1 -or $runtimeVersionText -notmatch '^v?(\d+\.\d+\.\d+\.\d+)$') {
        throw 'The hosted fixture must have a readable installed x64 VC runtime version'
    }
    if ([version]$Matches[1] -ge [version]'99.0.0.0') {
        throw 'The hosted fixture must have an installed x64 VC runtime below the test minimum'
    }
    $preflightLog = Join-Path $work 'prerequisite-test.log'
    $preflightApp = Join-Path $work 'must-not-install'
    $preflight = [IO.File]::Open($prerequisiteInstallerPath, [IO.FileMode]::Open,
        [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ((Get-FileHash -InputStream $preflight -Algorithm SHA256).Hash -ine $PrerequisiteTestInstallerSha256) {
            throw 'Prerequisite-test installer bytes differ from the producer SHA-256'
        }
        [void](Invoke-CheckedProcess $prerequisiteInstallerPath @('/SP-', '/VERYSILENT',
            '/SUPPRESSMSGBOXES', '/NORESTART', '/NOICONS', "/DIR=$preflightApp", "/LOG=$preflightLog") $false 30 1)
    } finally { $preflight.Dispose() }
    $preflightOutput = [IO.File]::ReadAllText($preflightLog)
    if ($preflightOutput -notmatch [regex]::Escape(
        'ZUPT-VC-RUNTIME-REQUIRED: Microsoft Visual C++ v14 x64 Redistributable version 99.0.0.0 or newer is required. Install it from https://aka.ms/vc14/vc_redist.x64.exe')) {
        throw 'The test installer did not log the exact VC runtime prerequisite diagnostic'
    }
    if (Test-Path -LiteralPath $preflightApp) {
        throw 'The installer created its target before rejecting the missing prerequisite'
    }
    foreach ($key in @("HKLM:\$uninstall", "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\$id",
                        "HKCU:\$uninstall", 'HKCU:\Software\Classes\.zupt', 'HKCU:\Software\Classes\ZUPT.Archive')) {
        if (Test-Path -LiteralPath $key) { throw 'Prerequisite rejection changed installation or association state' }
    }

    # Keep the checked producer artifact read-only and non-deletable while Setup runs.
    $source = [IO.File]::Open($installerPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ((Get-FileHash -InputStream $source -Algorithm SHA256).Hash -ine $InstallerSha256) {
            throw 'Installer bytes differ from the producer SHA-256'
        }
        [void](Invoke-CheckedProcess $installerPath @('/SP-', '/VERYSILENT', '/SUPPRESSMSGBOXES',
            '/NORESTART', '/NOICONS', '/TASKS=', "/DIR=$app") $false 120)
        $setupSucceeded = $true
    } finally { $source.Dispose() }
    foreach ($name in @('SECURITY.md', 'INSTALL.md', 'THREAT_MODEL.md', 'DISTRIBUTION.md',
                        'docs/USER_GUIDE.md', 'docs/GUIA_USUARIO.pt-BR.md', 'LICENSE', 'NOTICE')) {
        Assert-SameFile (Join-Path $root $name) (Join-Path $app $name)
    }
    $notices = Join-Path $app 'third-party-runtime-notices'
    foreach ($item in Get-ChildItem -LiteralPath $noticeRoot -File -Recurse) {
        $relative = [IO.Path]::GetRelativePath($noticeRoot, $item.FullName)
        Assert-SameFile $item.FullName (Join-Path $notices "provided-runtime-notices/$relative")
    }
    foreach ($name in @('MANIFEST.txt', 'MSVC-RUNTIME-NOTICE.txt', 'QT-NOTICE.txt')) {
        if ((Get-Item -LiteralPath (Join-Path $notices "provided-runtime-notices/$name")).Length -eq 0) {
            throw "Required runtime notice $name is empty"
        }
    }
    foreach ($dir in @('qt-licenses', 'qt-sbom', 'rust-vendor')) {
        if (@(Get-ChildItem -LiteralPath (Join-Path $notices $dir) -Recurse -File).Count -eq 0) {
            throw "Required installed runtime inventory is empty: $dir"
        }
    }
    if (-not $env:ZUPT_QT_LICENSES_DIR -or
        -not (Test-Path -LiteralPath $env:ZUPT_QT_LICENSES_DIR -PathType Container)) {
        throw 'The original ZUPT_QT_LICENSES_DIR tree is required for installed notice verification'
    }
    $originalQtLicenses = (Get-Item -LiteralPath $env:ZUPT_QT_LICENSES_DIR -ErrorAction Stop).FullName
    Assert-TreeMatches $originalQtLicenses (Join-Path $notices 'qt-licenses')

    $forbiddenRuntimePattern = '^(?:vc_redist.*\.exe|(?:msvcp|msvcr|vcruntime|concrt|vcomp|vccorlib|mfc|atl)1[0-9]{2}.*\.dll|(?:api-ms-win-crt-.*|ucrtbase)\.dll|(?:d3dcompiler_.*|dxcompiler|dxil|opengl32sw)\.dll)$'
    $forbiddenRuntime = @(Get-ChildItem -LiteralPath $app -Force -File -Recurse |
        Where-Object { $_.Name -match $forbiddenRuntimePattern })
    if ($forbiddenRuntime.Count -gt 0) {
        throw "Installed product contains a forbidden bundled system runtime: $($forbiddenRuntime[0].Name)"
    }
    Add-Type -AssemblyName System.Reflection.Metadata
    $stream = [IO.File]::OpenRead($gui)
    try {
        $pe = [Reflection.PortableExecutable.PEReader]::new($stream)
        try {
            if ($pe.PEHeaders.PEHeader.Subsystem.ToString() -cne 'WindowsGui') {
                throw 'Installed GUI does not declare the Windows GUI subsystem'
            }
        } finally { $pe.Dispose() }
    } finally { $stream.Dispose() }
    if ((Invoke-CheckedProcess $cli @('--version') $true 30) -notmatch '(?m)^Implementation: Rust(?:;[^\r\n]*)?\r?$') {
        throw 'Installed CLI did not identify the Rust implementation'
    }
    if ((Invoke-CheckedProcess $gui @('--version') $true 30) -notmatch "(?m)^zupt-gui $([regex]::Escape($version))\s*$") {
        throw 'Installed GUI could not discover the matching CLI'
    }
    if ((Invoke-CheckedProcess $gui @('--selftest') $true 45) -notmatch 'selftest OK.*six tabs presented') {
        throw 'Installed GUI did not verify the CLI and render all six tabs'
    }
    [IO.File]::WriteAllBytes((Join-Path $work 'input.bin'), [byte[]]@(0, 1, 128, 255))
    [void](Invoke-CheckedProcess $cli @('compress', 'result.zupt', 'input.bin') $true 30)
    [void](Invoke-CheckedProcess $cli @('test', 'result.zupt') $true 30)
    [void](Invoke-CheckedProcess $cli @('extract', '-o', 'restored', 'result.zupt') $true 30)
    Assert-SameFile (Join-Path $work 'input.bin') (Join-Path $work 'restored/input.bin')
} finally {
    $uninstaller = Join-Path $app 'unins000.exe'
    if ($setupSucceeded -or ((Test-Path -LiteralPath $uninstaller -PathType Leaf) -and
        (Test-Path -LiteralPath (Join-Path $app 'unins000.dat') -PathType Leaf))) {
        Assert-RunnerArtifact $uninstaller
        [void](Invoke-CheckedProcess $uninstaller @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART') $false 120)
        if ((Test-Path -LiteralPath $gui) -or (Test-Path -LiteralPath $cli)) {
            throw 'Uninstaller left installed product executables'
        }
    }
}
Write-Host 'PASS: installed GUI, CLI round trip, runtime notices and uninstall'
