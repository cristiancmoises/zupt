# SPDX-License-Identifier: AGPL-3.0-or-later
# Build, deploy, smoke-test and package the native Rust/MSVC Windows GUI.
# All compilation is locked/offline; this helper never installs or downloads tools.
#Requires -Version 7.2
[CmdletBinding()]
param(
    [string]$Version,
    [Parameter(Mandatory)][string]$OutputDirectory,
    [string]$PrerequisiteTestOutputDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-QmakeValue([string]$Qmake, [string]$Key) {
    $value = & $Qmake -query $Key
    if ($LASTEXITCODE -ne 0 -or -not $value) {
        throw "qmake did not report $Key"
    }
    return ([string]$value).Trim()
}

function Assert-NonemptyFile([string]$Path, [string]$Description) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Description is missing: $Path"
    }
    if ((Get-Item -LiteralPath $Path).Length -le 0) {
        throw "$Description must not be empty: $Path"
    }
}

function Set-PrivateDirectoryAcl([string]$Path) {
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    $currentSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
    $systemSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-18')
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $propagation = [System.Security.AccessControl.PropagationFlags]::None
    $allow = [System.Security.AccessControl.AccessControlType]::Allow
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $acl.SetOwner($currentSid)
    $acl.SetAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $currentSid, $full, $inherit, $propagation, $allow))
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
        $systemSid, $full, $inherit, $propagation, $allow))
    Set-Acl -LiteralPath $Path -AclObject $acl
}

function Copy-RustDependencyLicenses([string]$Root, [string]$Destination) {
    $manifests = @(
        Get-ChildItem -LiteralPath (Join-Path $Root 'rust/vendor') -Filter Cargo.toml -File -Recurse
        Get-ChildItem -LiteralPath (Join-Path $Root 'rust/gui/vendor') -Filter Cargo.toml -File -Recurse
    )
    if ($manifests.Count -eq 0) { throw 'No vendored Rust dependency manifests were found' }
    $validated = foreach ($manifest in $manifests) {
        $package = $manifest.Directory
        $files = @(Get-ChildItem -LiteralPath $package.FullName -File -Force | Where-Object {
            $_.Name -like 'LICENSE*' -or $_.Name -like 'COPYING*' -or
            $_.Name -like 'COPYRIGHT*' -or $_.Name -like 'NOTICE*' -or
            $_.Name -eq 'ZUPT-PATCH.md'
        })
        $required = @($files | Where-Object { $_.Name -like 'LICENSE*' -or $_.Name -like 'COPYING*' })
        if ($required.Count -eq 0) { throw "Missing vendored Rust license for $($package.Name)" }
        foreach ($file in $files) {
            if ($file.Length -le 0) { throw "Empty vendored Rust notice: $($package.Name)/$($file.Name)" }
        }
        [pscustomobject]@{ Package = $package.Name; Files = $files }
    }

    foreach ($package in $validated) {
        $packageDirectory = Join-Path $Destination $package.Package
        New-Item -ItemType Directory -Path $packageDirectory -ErrorAction Stop | Out-Null
        foreach ($file in $package.Files) {
            Copy-Item -LiteralPath $file.FullName -Destination $packageDirectory -Force
        }
    }
    return $validated
}

function Invoke-StagedGui([string]$Executable, [string]$Argument, [string]$Label, [string]$Work, [int]$TimeoutSeconds) {
    $stdout = Join-Path $Work "$Label.stdout.txt"
    $stderr = Join-Path $Work "$Label.stderr.txt"
    $process = Start-Process -FilePath $Executable -ArgumentList $Argument -WorkingDirectory $script:AppStage `
        -RedirectStandardOutput $stdout -RedirectStandardError $stderr -PassThru
    if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
        try {
            $process.Kill($true)
            $null = $process.WaitForExit(5000)
        } catch { }
        $process.Dispose()
        throw "$Label exceeded its $TimeoutSeconds second timeout"
    }
    $process.Refresh()
    $output = ''
    if (Test-Path -LiteralPath $stdout) { $output += [IO.File]::ReadAllText($stdout) }
    if (Test-Path -LiteralPath $stderr) { $output += [IO.File]::ReadAllText($stderr) }
    $exitCode = $process.ExitCode
    $process.Dispose()
    if ($exitCode -ne 0) { throw "$Label failed with exit code ${exitCode}: $output" }
    return $output
}

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).Path
if (-not $IsWindows) { throw 'This installer build requires native Windows' }
if ($PSVersionTable.PSVersion -lt [version]'7.2') { throw 'PowerShell 7.2 or newer is required' }
if ($env:VSCMD_ARG_TGT_ARCH -notin @('x64', 'amd64')) {
    throw 'Run this script from an x64 MSVC developer shell'
}
if ($env:VCToolsVersion -notmatch '^14\.\d+\.\d+(?:\.\d+)?$') {
    throw 'The selected x64 MSVC developer shell must report a numeric v14 VCToolsVersion'
}
$toolsetVersion = [version]$env:VCToolsVersion
$minimumRuntime = [version]::new($toolsetVersion.Major, $toolsetVersion.Minor,
    $toolsetVersion.Build, [Math]::Max(0, $toolsetVersion.Revision)).ToString(4)

foreach ($variable in @('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS')) {
    if ([Environment]::GetEnvironmentVariable($variable)) {
        throw "Unset $variable before building the GUI installer"
    }
}

$header = Get-Content -LiteralPath (Join-Path $root 'rust/format/Cargo.toml') -Raw
$match = [regex]::Match($header, '(?m)^version = "([0-9]+(?:\.[0-9]+){1,3})"')
if (-not $match.Success) { throw 'Could not read the product version from rust/format/Cargo.toml' }
$sourceVersion = $match.Groups[1].Value
if (-not $Version) { $Version = $sourceVersion }
elseif ($Version -ne $sourceVersion) { throw 'Requested installer version differs from rust/format/Cargo.toml' }
if ($Version -notmatch '^[0-9]+(?:\.[0-9]+){1,3}$') { throw 'Invalid installer version' }

$toolNames = @('cargo', 'rustc', 'qmake', 'ISCC.exe', 'link.exe', 'dumpbin.exe')
$tools = @{}
foreach ($name in $toolNames) { $tools[$name] = (Get-Command $name -CommandType Application -ErrorAction Stop).Source }
$rustCompiler = & $tools['rustc'] '+1.93.0' -vV
if ($LASTEXITCODE -ne 0 -or $rustCompiler -notcontains 'host: x86_64-pc-windows-msvc') {
    throw 'The pinned Rust 1.93 x64 MSVC toolchain is required'
}
$qmake = $tools['qmake']
$qtVersion = Get-QmakeValue $qmake 'QT_VERSION'
$qtPrefix = Get-QmakeValue $qmake 'QT_INSTALL_PREFIX'
$qtBins = Get-QmakeValue $qmake 'QT_INSTALL_BINS'
$qtLibraries = Get-QmakeValue $qmake 'QT_INSTALL_LIBS'
$qtHeaders = Get-QmakeValue $qmake 'QT_INSTALL_HEADERS'
$qtPlugins = Get-QmakeValue $qmake 'QT_INSTALL_PLUGINS'
$qtSpec = Get-QmakeValue $qmake 'QMAKE_SPEC'
if ($qtVersion -ne '6.8.3' -or $qtSpec -notmatch 'msvc') {
    throw "Qt 6.8.3 for MSVC is required; found Qt $qtVersion ($qtSpec)"
}
$windeploy = Join-Path $qtBins 'windeployqt.exe'
if (-not (Test-Path -LiteralPath $windeploy -PathType Leaf)) { throw 'Matching Qt windeployqt.exe is missing' }
$deployVersion = (& $windeploy --version 2>&1 | Out-String)
if ($LASTEXITCODE -ne 0 -or $deployVersion -notmatch [regex]::Escape($qtVersion)) {
    throw 'windeployqt does not match the selected qmake version'
}

$noticeInput = $env:ZUPT_WINDOWS_RUNTIME_NOTICES_DIR
if (-not $noticeInput -or -not (Test-Path -LiteralPath $noticeInput -PathType Container)) {
    throw 'Set ZUPT_WINDOWS_RUNTIME_NOTICES_DIR to the complete Qt/MSVC runtime notice directory'
}
$noticeInput = (Resolve-Path -LiteralPath $noticeInput).Path
foreach ($notice in @('MANIFEST.txt', 'QT-NOTICE.txt', 'MSVC-RUNTIME-NOTICE.txt')) {
    Assert-NonemptyFile (Join-Path $noticeInput $notice) "Required runtime notice $notice"
}

$sbomSource = Join-Path $qtPrefix 'sbom'
$qtSboms = @(Get-ChildItem -LiteralPath $sbomSource -Filter '*.spdx' -File -Recurse -ErrorAction SilentlyContinue)
if ($qtSboms.Count -eq 0) { throw 'Qt 6.8 SBOM SPDX files are missing; refusing an undocumented Qt runtime' }
$qtLicenseDirectory = $env:ZUPT_QT_LICENSES_DIR
if ($qtLicenseDirectory) {
    if (-not (Test-Path -LiteralPath $qtLicenseDirectory -PathType Container)) {
        throw 'ZUPT_QT_LICENSES_DIR does not name a directory'
    }
} else {
    $qtInstallRoot = Split-Path -Parent (Split-Path -Parent $qtPrefix)
    $candidates = @(
        (Join-Path $qtPrefix 'licenses'),
        (Join-Path $qtPrefix 'Licenses'),
        (Join-Path $qtInstallRoot 'licenses'),
        (Join-Path $qtInstallRoot 'Licenses')
    )
    $qtLicenseDirectory = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Container } | Select-Object -First 1
}
if (-not $qtLicenseDirectory -or @(Get-ChildItem -LiteralPath $qtLicenseDirectory -File -Recurse -ErrorAction SilentlyContinue).Count -eq 0) {
    throw 'Qt license texts are missing; set ZUPT_QT_LICENSES_DIR to the complete Qt license directory'
}
$qtLicenseDirectory = (Resolve-Path -LiteralPath $qtLicenseDirectory).Path

$output = [IO.Path]::GetFullPath($OutputDirectory)
$rootPrefix = $root.TrimEnd('\') + '\'
if ($output.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Installer output must be outside the source checkout'
}
if ($output.TrimEnd('\') -eq $root.TrimEnd('\')) {
    throw 'Installer output must be outside the source checkout'
}
if (-not (Test-Path -LiteralPath $output -PathType Container)) {
    New-Item -ItemType Directory -Path $output -ErrorAction Stop | Out-Null
}
$finalInstaller = Join-Path $output "ZUPT-Setup-$Version.exe"
if (Test-Path -LiteralPath $finalInstaller) { throw "Refusing to overwrite existing installer: $finalInstaller" }

$negativeOutput = $null
if ($PrerequisiteTestOutputDirectory) {
    $negativeOutput = [IO.Path]::GetFullPath($PrerequisiteTestOutputDirectory)
    if ($negativeOutput.TrimEnd('\') -ieq $root.TrimEnd('\') -or
        $negativeOutput.StartsWith($rootPrefix, [StringComparison]::OrdinalIgnoreCase) -or
        $negativeOutput.StartsWith($output.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) -or
        (Test-Path -LiteralPath $negativeOutput)) {
        throw 'The prerequisite test installer needs a new directory outside both the checkout and product output'
    }
}

$work = Join-Path $env:TEMP ("zupt-gui-rust-" + [guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $work) { throw 'Private work directory unexpectedly exists' }
New-Item -ItemType Directory -Path $work -ErrorAction Stop | Out-Null
$cliProducts = Join-Path $work 'cli-products'
$cargoTarget = Join-Path $work 'gui-target'
$qtRuntime = Join-Path $work 'qt-runtime'
$appStage = Join-Path $work 'app'
$runtimeNotices = Join-Path $work 'runtime-notices'
$installerStage = Join-Path $work 'installer-output'
$script:AppStage = $appStage
try {
    Set-PrivateDirectoryAcl $work
    foreach ($directory in @($qtRuntime, $appStage, $runtimeNotices, $installerStage)) {
        New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null
    }
} catch {
    if (Test-Path -LiteralPath $work -PathType Container) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
    throw
}

$environmentNames = @(
    'RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS',
    'CARGO_TARGET_DIR', 'CARGO_BUILD_JOBS', 'QT_INCLUDE_PATH', 'QT_LIBRARY_PATH', 'QMAKE',
    'ZUPT_BIN', 'PATH', 'QT_QPA_PLATFORM', 'QT_PLUGIN_PATH', 'QT_QPA_PLATFORM_PLUGIN_PATH',
    'QT_QPA_PLATFORMTHEME', 'QT_QUICK_BACKEND', 'QML2_IMPORT_PATH', 'QML_IMPORT_PATH'
)
$previousEnvironment = @{}
foreach ($name in $environmentNames) { $previousEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process') }
try {
    Push-Location $root
    try {
        & (Join-Path $root 'scripts/build-rust-windows.ps1') -OutputDirectory $cliProducts -Jobs 2
        $cliExe = Join-Path $cliProducts 'bin/zupt.exe'
        Assert-NonemptyFile $cliExe 'Source-built Rust CLI'
        $cliVersion = (& $cliExe --version 2>&1 | Out-String)
        if ($LASTEXITCODE -ne 0 -or
            $cliVersion -notmatch "(?m)^zupt\s+$([regex]::Escape($Version))(?:\s|$)" -or
            $cliVersion -notmatch '(?m)^Implementation: Rust(?:$|[;\s])') {
            throw 'CLI is not the current source-built Rust/MSVC product or its version differs'
        }

        $env:CARGO_TARGET_DIR = $cargoTarget
        $env:CARGO_BUILD_JOBS = '2'
        $env:QT_INCLUDE_PATH = $qtHeaders
        $env:QT_LIBRARY_PATH = $qtLibraries
        $env:QMAKE = $qmake
        & $tools['cargo'] '+1.93.0' build --locked --offline --release --target x86_64-pc-windows-msvc `
            --manifest-path (Join-Path $root 'rust/gui/Cargo.toml') --features desktop --bin zupt-gui
        if ($LASTEXITCODE -ne 0) { throw "Rust GUI build failed with exit code $LASTEXITCODE" }
        $guiExe = Join-Path $cargoTarget 'x86_64-pc-windows-msvc/release/zupt-gui.exe'
        Assert-NonemptyFile $guiExe 'Source-built Rust GUI'

        $deployLog = Join-Path $work 'windeployqt.log'
        & $windeploy --release --no-compiler-runtime --no-system-d3d-compiler `
            --no-system-dxc-compiler --no-opengl-sw --qmldir (Join-Path $root 'rust/gui/ui') `
            --dir $qtRuntime $guiExe *> $deployLog
        if ($LASTEXITCODE -ne 0) {
            throw "windeployqt failed; see private build log $deployLog"
        }
        # Win10+ supplies Direct3D 11. The Visual C++ runtime is an explicitly
        # checked system prerequisite. The built-in Qt Quick software backend
        # renders the offscreen self-test without a separate Mesa distribution.
        foreach ($file in Get-ChildItem -LiteralPath $qtRuntime -File -Recurse) {
            if ($file.Name -match '^(?:vc_redist.*\.exe|(?:ucrtbase|api-ms-win-crt-.*)\.dll|(?:msvcp|vcruntime|concrt|vcomp|vccorlib|mfc|atl)1[0-9]{2}.*\.dll|(?:d3dcompiler_.*|dxcompiler|dxil|opengl32sw)\.dll)$') {
                throw "Unexpected external runtime in the staged Qt package: $($file.Name)"
            }
        }
        foreach ($required in @(
            'Qt6Core.dll', 'Qt6Gui.dll', 'Qt6Qml.dll', 'Qt6Quick.dll', 'Qt6Widgets.dll',
            'Qt6Multimedia.dll', 'qml/QtMultimedia/qmldir',
            'imageformats/qgif.dll', 'imageformats/qjpeg.dll', 'imageformats/qwebp.dll',
            'platforms/qwindows.dll'
        )) {
            Assert-NonemptyFile (Join-Path $qtRuntime $required) "Deployed Qt runtime component $required"
        }
        $mediaPlugins = Join-Path $qtRuntime 'multimedia'
        if (@(Get-ChildItem -LiteralPath $mediaPlugins -File -Filter '*.dll' -ErrorAction Stop).Count -eq 0) {
            throw 'The Qt Multimedia playback backend is missing'
        }
        $offscreenSource = Join-Path $qtPlugins 'platforms/qoffscreen.dll'
        Assert-NonemptyFile $offscreenSource 'Qt offscreen platform plugin required by the GUI self-test'
        $platformDirectory = Join-Path $qtRuntime 'platforms'
        New-Item -ItemType Directory -Path $platformDirectory -Force | Out-Null
        Copy-Item -LiteralPath $offscreenSource -Destination $platformDirectory -Force
        Assert-NonemptyFile (Join-Path $qtRuntime 'platforms/qoffscreen.dll') 'Staged Qt offscreen platform plugin'
        if (@(Get-ChildItem -LiteralPath (Join-Path $qtRuntime 'qml') -Directory -ErrorAction SilentlyContinue).Count -eq 0) {
            throw 'windeployqt did not deploy the required QML imports'
        }
        Copy-Item -LiteralPath $guiExe -Destination (Join-Path $appStage 'zupt-gui.exe')
        Copy-Item -LiteralPath $cliExe -Destination (Join-Path $appStage 'zupt.exe')
        Get-ChildItem -LiteralPath $qtRuntime -Force | Copy-Item -Destination $appStage -Recurse -Force

        $providedNotices = Join-Path $runtimeNotices 'provided-runtime-notices'
        New-Item -ItemType Directory -Path $providedNotices -ErrorAction Stop | Out-Null
        Get-ChildItem -LiteralPath $noticeInput -Force | Copy-Item -Destination $providedNotices -Recurse -Force
        $qtLicenses = Join-Path $runtimeNotices 'qt-licenses'
        $qtSbom = Join-Path $runtimeNotices 'qt-sbom'
        New-Item -ItemType Directory -Path $qtLicenses -ErrorAction Stop | Out-Null
        New-Item -ItemType Directory -Path $qtSbom -ErrorAction Stop | Out-Null
        Get-ChildItem -LiteralPath $qtLicenseDirectory -Force | Copy-Item -Destination $qtLicenses -Recurse -Force
        foreach ($sbom in $qtSboms) {
            $relative = [IO.Path]::GetRelativePath($sbomSource, $sbom.FullName)
            $destination = Join-Path $qtSbom $relative
            New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force | Out-Null
            Copy-Item -LiteralPath $sbom.FullName -Destination $destination -Force
        }
        $rustNoticeRoot = Join-Path $runtimeNotices 'rust-vendor'
        New-Item -ItemType Directory -Path $rustNoticeRoot -ErrorAction Stop | Out-Null
        $rustPackages = Copy-RustDependencyLicenses $root $rustNoticeRoot
        $rustNotice = @(
            'Bundled Rust dependencies: source license files are grouped by Cargo package below rust-vendor/.'
            'The runtime component inventory and Qt SPDX SBOM files are included in this directory.'
        )
        $rustNotice | Set-Content -LiteralPath (Join-Path $runtimeNotices 'RUST-DEPENDENCY-NOTICE.txt') -Encoding utf8

        $manifest = [System.Collections.Generic.List[string]]::new()
        $manifest.Add("ZUPT Rust/Qt Windows GUI runtime manifest")
        $manifest.Add("Product version: $Version")
        $manifest.Add("GUI implementation: Rust/MSVC x86_64")
        $manifest.Add("Qt version: $qtVersion")
        $manifest.Add("External prerequisite: Microsoft Visual C++ v14 x64 runtime $minimumRuntime or newer")
        $manifest.Add('Microsoft runtime installer: https://aka.ms/vc14/vc_redist.x64.exe')
        $manifest.Add('Qt deploy method: windeployqt --release --no-compiler-runtime --no-system-d3d-compiler --no-system-dxc-compiler --no-opengl-sw --qmldir rust/gui/ui. The qoffscreen plugin comes from the same Qt installation.')
        $manifest.Add('Deployed Qt runtime files:')
        foreach ($file in Get-ChildItem -LiteralPath $qtRuntime -File -Recurse | Sort-Object FullName) {
            $relative = [IO.Path]::GetRelativePath($qtRuntime, $file.FullName).Replace('\', '/')
            $manifest.Add("  $relative  SHA256=$((Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant())")
        }
        $manifest.Add('Qt SBOM SPDX files:')
        foreach ($sbom in Get-ChildItem -LiteralPath $qtSbom -File -Recurse | Sort-Object FullName) {
            $relative = [IO.Path]::GetRelativePath($qtSbom, $sbom.FullName).Replace('\', '/')
            $manifest.Add("  qt-sbom/$relative")
        }
        $manifest.Add('Qt license text files:')
        foreach ($license in Get-ChildItem -LiteralPath $qtLicenses -File -Recurse | Sort-Object FullName) {
            $relative = [IO.Path]::GetRelativePath($qtLicenses, $license.FullName).Replace('\', '/')
            $manifest.Add("  qt-licenses/$relative")
        }
        $manifest.Add('Rust dependency license files:')
        foreach ($package in $rustPackages | Sort-Object Package) {
            foreach ($license in $package.Files | Sort-Object Name) {
                $manifest.Add("  rust-vendor/$($package.Package)/$($license.Name)")
            }
        }
        $manifest.Add('User-provided runtime notice manifest: provided-runtime-notices/MANIFEST.txt')
        $manifest | Set-Content -LiteralPath (Join-Path $runtimeNotices 'MANIFEST.txt') -Encoding utf8

        $priorPath = $env:PATH
        $env:PATH = "$appStage;$env:SystemRoot\System32;$env:SystemRoot"
        $env:QT_QPA_PLATFORM = 'offscreen'
        $env:QT_QPA_PLATFORMTHEME = ''
        $env:QT_QUICK_BACKEND = 'software'
        $env:QT_PLUGIN_PATH = Join-Path $appStage 'plugins'
        $env:QT_QPA_PLATFORM_PLUGIN_PATH = Join-Path $appStage 'platforms'
        $env:QML2_IMPORT_PATH = Join-Path $appStage 'qml'
        $env:QML_IMPORT_PATH = Join-Path $appStage 'qml'
        $env:ZUPT_BIN = Join-Path $appStage 'zupt.exe'
        $guiVersion = Invoke-StagedGui (Join-Path $appStage 'zupt-gui.exe') '--version' 'gui-version' $work 30
        if ($guiVersion -notmatch "(?m)^zupt-gui\s+$([regex]::Escape($Version))\s*$") {
            throw 'Staged GUI version did not match the installer version using staged Qt/CLI paths'
        }
        $selfTest = Invoke-StagedGui (Join-Path $appStage 'zupt-gui.exe') '--selftest' 'gui-selftest' $work 30
        if ($selfTest -notmatch 'selftest OK' -or $selfTest -notmatch 'six tabs presented') {
            throw 'Staged GUI self-test did not confirm a presented six-tab window'
        }
        $env:PATH = $priorPath

        $iss = Join-Path $root 'packaging/windows/zupt-gui.iss'
        $setupInputs = @("/DAppVersion=$Version", "/DGuiExecutable=$(Join-Path $appStage 'zupt-gui.exe')",
            "/DCliExecutable=$(Join-Path $appStage 'zupt.exe')", "/DQtRuntimeDir=$qtRuntime",
            "/DRuntimeNoticesDir=$runtimeNotices")
        $installerName = "ZUPT-Setup-$Version.exe"
        if ($negativeOutput) {
            $negativeStage = Join-Path $work 'prerequisite-test-output'
            New-Item -ItemType Directory -Path $negativeStage -ErrorAction Stop | Out-Null
            & $tools['ISCC.exe'] @setupInputs '/DMinimumVCRuntime=99.0.0.0' "/DBuildOutputDir=$negativeStage" $iss
            if ($LASTEXITCODE -ne 0) { throw "Test installer compilation failed with exit code $LASTEXITCODE" }
            Assert-NonemptyFile (Join-Path $negativeStage $installerName) 'Prerequisite test installer'
        }
        & $tools['ISCC.exe'] @setupInputs "/DMinimumVCRuntime=$minimumRuntime" "/DBuildOutputDir=$installerStage" $iss
        if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed with exit code $LASTEXITCODE" }
        $stagedInstaller = Join-Path $installerStage $installerName
        Assert-NonemptyFile $stagedInstaller 'Compiled installer'
        if (Test-Path -LiteralPath $finalInstaller) { throw "Refusing to overwrite existing installer: $finalInstaller" }
        if ($negativeOutput) {
            New-Item -ItemType Directory -Path $negativeOutput -ErrorAction Stop | Out-Null
            [IO.File]::Move((Join-Path $negativeStage $installerName), (Join-Path $negativeOutput $installerName))
        }
        [IO.File]::Move($stagedInstaller, $finalInstaller)
        Write-Host "PASS: built Rust/MSVC Qt installer $finalInstaller"
    } finally {
        Pop-Location
    }
} finally {
    foreach ($name in $environmentNames) {
        [Environment]::SetEnvironmentVariable($name, $previousEnvironment[$name], 'Process')
    }
    if (Test-Path -LiteralPath $work -PathType Container) {
        Remove-Item -LiteralPath $work -Recurse -Force
    }
}
