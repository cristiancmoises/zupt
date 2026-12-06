@echo off
rem SPDX-License-Identifier: AGPL-3.0-or-later
rem Build the native Rust/MSVC GUI installer from already-installed tools.
rem Requires PowerShell 7.2, Rust 1.93, an x64 MSVC developer shell, Qt 6.8.3
rem for MSVC, Inno Setup 6, and complete runtime notices. This script downloads
rem nothing and refuses to replace an existing installer.
rem ZUPT_WINDOWS_RUNTIME_NOTICES_DIR must include nonempty MANIFEST.txt,
rem QT-NOTICE.txt and MSVC-RUNTIME-NOTICE.txt. Set ZUPT_QT_LICENSES_DIR to
rem the original Qt license tree from prepare-qt-runtime-notices.py. The x64
rem Visual C++ v14 runtime is a separately checked installation prerequisite.

setlocal EnableExtensions
for %%I in ("%~dp0\..\..\..") do set "REPO_ROOT=%%~fI"
if not defined ZUPT_DIST_DIR set "ZUPT_DIST_DIR=%TEMP%\zupt-release"
where pwsh.exe >nul 2>nul || (
  echo ERROR: PowerShell 7.2 or newer is required.>&2
  endlocal & exit /b 1
)

if "%~1"=="" (
  pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%REPO_ROOT%\scripts\build-rust-gui-windows.ps1" -OutputDirectory "%ZUPT_DIST_DIR%"
) else (
  pwsh.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%REPO_ROOT%\scripts\build-rust-gui-windows.ps1" -Version "%~1" -OutputDirectory "%ZUPT_DIST_DIR%"
)
set "RC=%ERRORLEVEL%"
endlocal & exit /b %RC%
