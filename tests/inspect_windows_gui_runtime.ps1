# SPDX-License-Identifier: AGPL-3.0-or-later
# Read-only inventory for the Qt/MSVC files used by the Windows GUI installer.
# Emits names, sizes, and hashes only; it never copies files or creates notices.
#Requires -Version 7.2
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:MaxFiles = 20000
$script:MaxBytes = 1073741824

function Get-UniqueApplication([string]$Name, [bool]$Required) {
    $commands = @(Get-Command -Name $Name -CommandType Application -All -ErrorAction SilentlyContinue)
    $found = @($commands | Group-Object { [IO.Path]::GetFullPath($_.Source) } | ForEach-Object { $_.Group[0] })
    if ($found.Count -gt 1) { throw "Ambiguous tool on PATH: $Name" }
    if ($found.Count -eq 0) {
        if ($Required) { throw "Required tool is missing: $Name" }
        return $null
    }
    return $found[0].Source
}

function Get-QmakeValue([string]$Qmake, [string]$Key) {
    $value = @(& $Qmake -query $Key 2>$null)
    if ($LASTEXITCODE -ne 0 -or $value.Count -ne 1 -or -not [string]$value[0]) {
        throw "qmake query failed or was ambiguous: $Key"
    }
    return ([string]$value[0]).Trim()
}

function Test-ReparsePoint([IO.FileSystemInfo]$Item) {
    return (($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Test-DirectoryCandidate([string]$Path, [string]$Label) {
    try {
        $candidate = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        return [bool]$candidate.PSIsContainer
    } catch [System.Management.Automation.ItemNotFoundException] {
        return $false
    } catch {
        throw "$Label path check failed: $($_.Exception.GetType().Name)"
    }
}

function Get-RootFiles([string]$RootId, [string]$Path, [scriptblock]$Include) {
    try {
        try {
            $root = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        } catch [System.Management.Automation.ItemNotFoundException] {
            return [pscustomobject]@{ id = $RootId; status = 'absent'; files = @() }
        }
        if (Test-ReparsePoint $root) { throw 'root is a reparse point' }

        $directories = [System.Collections.Generic.Stack[System.IO.DirectoryInfo]]::new()
        $directories.Push([IO.DirectoryInfo]$root)
        $files = [System.Collections.Generic.List[object]]::new()
        [long]$totalBytes = 0
        [int]$visited = 0

        while ($directories.Count -gt 0) {
            $directory = $directories.Pop()
            foreach ($item in Get-ChildItem -LiteralPath $directory.FullName -Force -ErrorAction Stop) {
                $visited++
                if ($visited -gt ($script:MaxFiles * 4)) { throw 'inventory entry bound exceeded' }
                if (Test-ReparsePoint $item) { throw 'reparse point encountered below inventory root' }
                if ($item.PSIsContainer) {
                    $directories.Push([IO.DirectoryInfo]$item)
                    continue
                }
                $relative = [IO.Path]::GetRelativePath($root.FullName, $item.FullName).Replace('\', '/')
                if (-not (& $Include $relative $item.Name)) { continue }
                $length = [long]$item.Length
                $totalBytes += $length
                if ($files.Count -ge $script:MaxFiles -or $totalBytes -gt $script:MaxBytes) {
                    throw 'inventory bounds exceeded'
                }
                $hash = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                $files.Add([pscustomobject]@{ name = $relative; bytes = $length; sha256 = $hash })
            }
        }

        $ordered = @($files | Sort-Object -Property name)
        $status = if ($ordered.Count -gt 0) { 'present' } else { 'empty_or_no_matches' }
        return [pscustomobject]@{ id = $RootId; status = $status; files = $ordered }
    } catch {
        throw "Inventory failed for configured root '$RootId' (path withheld): $($_.Exception.GetType().Name)"
    }
}

if (-not $IsWindows) { throw 'This inventory requires native Windows' }
if ($env:VSCMD_VER -notmatch '^\d+(?:\.\d+){1,3}$' -or $env:VSCMD_ARG_TGT_ARCH -notin @('x64', 'amd64')) {
    throw 'Run from an x64 Visual Studio developer shell with a reported toolchain version'
}

$qmake = Get-UniqueApplication 'qmake.exe' $true
$qtVersion = Get-QmakeValue $qmake 'QT_VERSION'
$qtPrefix = Get-QmakeValue $qmake 'QT_INSTALL_PREFIX'
$qtSpec = Get-QmakeValue $qmake 'QMAKE_SPEC'
if ($qtVersion -ne '6.8.3' -or $qtSpec -notmatch 'msvc') {
    throw "Expected Qt 6.8.3 MSVC; qmake reported a different version or specification"
}
if (-not (Test-DirectoryCandidate $qtPrefix 'qmake QT_INSTALL_PREFIX')) {
    throw 'qmake QT_INSTALL_PREFIX does not exist'
}

try { $qtPrefixFull = [IO.Path]::GetFullPath($qtPrefix) } catch {
    throw 'qmake QT_INSTALL_PREFIX is not a valid filesystem path'
}
$qtVersionRoot = Split-Path -Parent $qtPrefixFull
$qtInstallRoot = Split-Path -Parent $qtVersionRoot
$licenseCandidates = [System.Collections.Generic.List[object]]::new()
$licenseCandidates.Add([pscustomobject]@{ id = 'qt-prefix-licenses'; path = Join-Path $qtPrefixFull 'licenses' })
$licenseCandidates.Add([pscustomobject]@{ id = 'qt-prefix-Licenses'; path = Join-Path $qtPrefixFull 'Licenses' })
$licenseCandidates.Add([pscustomobject]@{ id = 'qt-install-licenses'; path = Join-Path $qtInstallRoot 'licenses' })
$licenseCandidates.Add([pscustomobject]@{ id = 'qt-install-Licenses'; path = Join-Path $qtInstallRoot 'Licenses' })
if ($env:ZUPT_QT_LICENSES_DIR) {
    try { $configuredLicense = [IO.Path]::GetFullPath($env:ZUPT_QT_LICENSES_DIR) } catch {
        throw 'ZUPT_QT_LICENSES_DIR is not a valid filesystem path'
    }
    if (-not (Test-DirectoryCandidate $configuredLicense 'ZUPT_QT_LICENSES_DIR')) {
        throw 'ZUPT_QT_LICENSES_DIR is configured but unavailable'
    }
    $qtRootPrefix = $qtInstallRoot.TrimEnd('\') + '\'
    if (-not $configuredLicense.StartsWith($qtRootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'ZUPT_QT_LICENSES_DIR is outside the selected Qt installation root'
    }
    $licenseCandidates.Add([pscustomobject]@{ id = 'configured-qt-licenses'; path = $configuredLicense })
}

$qtLicenseInventory = foreach ($candidate in $licenseCandidates) {
    Get-RootFiles $candidate.id $candidate.path {
        param($relative, $name)
        return ($name -match '(?i)license|licence|copying|copyright|notice|third.party|lgpl|gpl|bsd|mit|apache|openssl|icu')
    }
}

$sbom = Get-RootFiles 'qt-prefix-sbom' (Join-Path $qtPrefixFull 'sbom') {
    param($relative, $name)
    return ($name -match '(?i)\.spdx$')
}

$vcInstall = $env:VCINSTALLDIR
if (-not $vcInstall -or -not (Test-DirectoryCandidate $vcInstall 'VCINSTALLDIR')) {
    throw 'VCINSTALLDIR is unavailable or does not exist; run from the selected VS 2022 developer shell'
}
try { $vcInstallFull = [IO.Path]::GetFullPath($vcInstall) } catch {
    throw 'VCINSTALLDIR is not a valid filesystem path'
}
$vsInstall = $env:VSINSTALLDIR
$licenseRootPaths = @(
    [pscustomobject]@{ id = 'vs-install-Licenses'; path = $(if ($vsInstall) { Join-Path $vsInstall 'Licenses' } else { '' }) },
    [pscustomobject]@{ id = 'vs-ide-Licenses'; path = $(if ($vsInstall) { Join-Path $vsInstall 'Common7/IDE/Licenses' } else { '' }) },
    [pscustomobject]@{ id = 'vs-ide-1033'; path = $(if ($vsInstall) { Join-Path $vsInstall 'Common7/IDE/1033' } else { '' }) },
    [pscustomobject]@{ id = 'vc-redist-license-files'; path = Join-Path $vcInstallFull 'Redist/MSVC' }
)
$licensePattern = '(?i)^(REDIST\.TXT|LICENSE.*|LICENCE.*|EULA.*|.*LICENSE.*|.*REDIST.*)$'
$vsLicenseInventory = foreach ($candidate in $licenseRootPaths) {
    if (-not $candidate.path) {
        [pscustomobject]@{ id = $candidate.id; status = 'absent'; files = @() }
    } else {
        Get-RootFiles $candidate.id $candidate.path {
            param($relative, $name)
            return ($name -match $licensePattern)
        }
    }
}

$redistRoot = Join-Path $vcInstallFull 'Redist/MSVC'
$redistInventory = Get-RootFiles 'vc-redist-msvc' $redistRoot {
    param($relative, $name)
    return (
        $relative -match '(?i)(^|/)x64/Microsoft\.VC\d+\.CRT/' -or
        $name -match '(?i)^vc_redist\.x64\.exe$' -or
        $name -match '(?i)^Microsoft_VC\d+_CRT_x64\.msm$' -or
        $name -match '(?i)^REDIST\.TXT$'
    )
}

$toolRedistInventory = [pscustomobject]@{ id = 'VCToolsRedistDir'; status = 'absent'; files = @() }
if ($env:VCToolsRedistDir) {
    try { $toolRedistRoot = [IO.Path]::GetFullPath($env:VCToolsRedistDir) } catch {
        throw 'VCToolsRedistDir is not a valid filesystem path'
    }
    $vcPrefix = $vcInstallFull.TrimEnd('\') + '\'
    if (-not $toolRedistRoot.StartsWith($vcPrefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'VCToolsRedistDir is outside VCINSTALLDIR'
    }
    if (-not (Test-DirectoryCandidate $toolRedistRoot 'VCToolsRedistDir')) {
        throw 'VCToolsRedistDir is configured but unavailable'
    }
    $toolRedistInventory = Get-RootFiles 'VCToolsRedistDir' $toolRedistRoot {
        param($relative, $name)
        return (
            $relative -match '(?i)(^|/)x64/Microsoft\.VC\d+\.CRT/' -or
            $relative -match '(?i)(^|/)Microsoft\.VC\d+\.CRT/' -or
            $name -match '(?i)^vc_redist\.x64\.exe$' -or
            $name -match '(?i)^Microsoft_VC\d+_CRT_x64\.msm$' -or
            $name -match '(?i)^REDIST\.TXT$'
        )
    }
}

$tools = [System.Collections.Generic.List[object]]::new()
$iscc = Get-UniqueApplication 'ISCC.exe' $false
if ($iscc) {
    $isccInfo = [Diagnostics.FileVersionInfo]::GetVersionInfo($iscc)
    $tools.Add([pscustomobject]@{
        name = 'ISCC.exe'; status = 'present'; version = $isccInfo.ProductVersion
        sha256 = (Get-FileHash -LiteralPath $iscc -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
    })
} else {
    $tools.Add([pscustomobject]@{ name = 'ISCC.exe'; status = 'absent'; version = $null; sha256 = $null })
}

$inventory = [ordered]@{
    schema = 'zupt-windows-gui-runtime-inventory-v1'
    qt = [ordered]@{
        version = $qtVersion
        specification = $qtSpec
        prefix = 'qmake QT_INSTALL_PREFIX (path withheld)'
        sbom = $sbom
        licenseCandidates = @($qtLicenseInventory)
        licenseNameMatches = @(
            foreach ($root in $qtLicenseInventory) {
                foreach ($file in $root.files) {
                    [pscustomobject]@{ root = $root.id; name = $file.name; bytes = $file.bytes; sha256 = $file.sha256 }
                }
            }
        )
    }
    msvc = [ordered]@{
        toolset = 'Visual Studio / VCINSTALLDIR (path withheld)'
        visualStudioVersion = $env:VSCMD_VER
        redist = $redistInventory
        toolRedist = $toolRedistInventory
        licenseCandidates = @($vsLicenseInventory)
        licenseNameMatches = @(
            foreach ($root in $vsLicenseInventory) {
                foreach ($file in $root.files) {
                    [pscustomobject]@{ root = $root.id; name = $file.name; bytes = $file.bytes; sha256 = $file.sha256 }
                }
            }
        )
    }
    tools = @($tools)
}
$inventory | ConvertTo-Json -Depth 8
