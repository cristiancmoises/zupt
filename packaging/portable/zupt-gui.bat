@echo off
rem SPDX-License-Identifier: AGPL-3.0-or-later
setlocal
set "GUI=%~dp0build\rust\release\zupt-gui.exe"
if not exist "%GUI%" (
  echo Build this source bundle first. See README.txt for the offline Cargo command. 1>&2
  exit /b 1
)
if not defined ZUPT_BIN if exist "%~dp0zupt.exe" set "ZUPT_BIN=%~dp0zupt.exe"
"%GUI%" %*
endlocal & exit /b %ERRORLEVEL%
