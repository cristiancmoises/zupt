; SPDX-License-Identifier: AGPL-3.0-or-later
; Inno Setup 6 recipe for source-built Rust/MSVC ZUPT Windows artifacts.
;
; The helper validates that these executables came from the current Rust build,
; that Qt was deployed with windeployqt, and that runtime notices are complete.

#ifndef AppVersion
  #error AppVersion must be defined
#endif
#ifndef GuiExecutable
  #error GuiExecutable must name the tested Rust/MSVC GUI executable
#endif
#ifndef CliExecutable
  #error CliExecutable must name the tested source-built Rust/MSVC zupt.exe
#endif
#ifndef QtRuntimeDir
  #error QtRuntimeDir must name the tested windeployqt runtime tree
#endif
#ifndef BuildOutputDir
  #error BuildOutputDir must be an external output directory
#endif
#ifndef RuntimeNoticesDir
  #error RuntimeNoticesDir must contain notices for the bundled Qt/MSVC/Rust runtime
#endif
#ifndef MinimumVCRuntime
  #error MinimumVCRuntime must match the selected MSVC compiler runtime
#endif

[Setup]
AppId={{59AD35E4-1860-445D-8E89-4563DB9ED4E2}
AppName=ZUPT
AppVersion={#AppVersion}
AppPublisher=Cristian Cezar Moises
AppPublisherURL=https://github.com/cristiancmoises/zupt
AppSupportURL=https://github.com/cristiancmoises/zupt/issues
DefaultDirName={autopf}\ZUPT
DefaultGroupName=ZUPT
UninstallDisplayIcon={app}\zupt.ico
SetupIconFile=..\..\gui\assets\zupt.ico
OutputDir={#BuildOutputDir}
OutputBaseFilename=ZUPT-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
LicenseFile=..\..\LICENSE
ChangesAssociations=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#GuiExecutable}"; DestDir: "{app}"; DestName: "zupt-gui.exe"; Flags: ignoreversion
Source: "{#CliExecutable}"; DestDir: "{app}"; DestName: "zupt.exe"; Flags: ignoreversion
Source: "{#QtRuntimeDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\gui\assets\zupt.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-AGPL-3.0"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-GPL-3.0"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-BSD-2-Clause"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-BSD-3-Clause"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-CC0-1.0"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\NOTICE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\THIRD-PARTY-NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\gui\LICENSE-GUI"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\gui\assets\README.md"; DestDir: "{app}"; DestName: "GUI-ASSET-PROVENANCE.md"; Flags: ignoreversion
Source: "{#RuntimeNoticesDir}\*"; DestDir: "{app}\third-party-runtime-notices"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion isreadme
Source: "..\..\README.pt-BR.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\DOCUMENTACAO.pt-BR.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion

Source: "..\..\SECURITY.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\DISTRIBUTION.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\AUDIT.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\INSTALL.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\THREAT_MODEL.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\docs\USER_GUIDE.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\..\docs\GUIA_USUARIO.pt-BR.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\..\docs\images\vault-gallery.png"; DestDir: "{app}\docs\images"; Flags: ignoreversion
Source: "..\..\docs\images\vault-gif.png"; DestDir: "{app}\docs\images"; Flags: ignoreversion
Source: "..\..\docs\images\vault-webp.png"; DestDir: "{app}\docs\images"; Flags: ignoreversion
Source: "..\..\docs\images\vault-mp4.png"; DestDir: "{app}\docs\images"; Flags: ignoreversion
Source: "..\..\docs\images\vault-webm.png"; DestDir: "{app}\docs\images"; Flags: ignoreversion

[Icons]
Name: "{group}\ZUPT GUI"; Filename: "{app}\zupt-gui.exe"; IconFilename: "{app}\zupt.ico"
Name: "{group}\ZUPT command prompt"; Filename: "{cmd}"; Parameters: "/K cd /d ""{app}"""
Name: "{group}\Uninstall ZUPT"; Filename: "{uninstallexe}"
Name: "{autodesktop}\ZUPT GUI"; Filename: "{app}\zupt-gui.exe"; IconFilename: "{app}\zupt.ico"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"
Name: "addtopath"; Description: "Add the ZUPT command to PATH for this user"; GroupDescription: "Command line:"

[Registry]
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "Path"; \
  ValueData: "{olddata};{app}"; Tasks: addtopath; Check: NeedsAddPath('{app}')
Root: HKCU; Subkey: "Software\Classes\.zupt"; ValueType: string; ValueName: ""; \
  ValueData: "ZUPT.Archive"; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\Classes\ZUPT.Archive"; ValueType: string; \
  ValueName: ""; ValueData: "ZUPT archive"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Classes\ZUPT.Archive\shell\open\command"; \
  ValueType: string; ValueName: ""; ValueData: """{app}\zupt-gui.exe"" --extract ""%1"""

[Run]
Filename: "{app}\zupt-gui.exe"; Description: "Launch ZUPT GUI"; \
  Flags: nowait postinstall skipifsilent

[Code]
const
  VCRuntimeRegistryKey = 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64';
  VCRuntimeDownloadUrl = 'https://aka.ms/vc14/vc_redist.x64.exe';

function NeedsAddPath(Param: string): Boolean;
var
  OrigPath: string;
begin
  if not RegQueryStringValue(HKEY_CURRENT_USER, 'Environment', 'Path', OrigPath) then
  begin
    Result := True;
    exit;
  end;
  Result := Pos(';' + ExpandConstant(Param) + ';', ';' + OrigPath + ';') = 0;
end;

function InitializeSetup(): Boolean;
var
  Installed: Cardinal;
  InstalledVersion: string;
  RequiredVersion: string;
  InstalledVersionNumber: Int64;
  RequiredVersionNumber: Int64;
  Diagnostic: string;
begin
  Result := False;
  Installed := 0;
  RequiredVersion := '{#MinimumVCRuntime}';
  Diagnostic := 'ZUPT-VC-RUNTIME-REQUIRED: Microsoft Visual C++ v14 x64 Redistributable version ' +
    RequiredVersion + ' or newer is required. Install it from ' + VCRuntimeDownloadUrl;

  if not RegQueryDWordValue(HKEY_LOCAL_MACHINE_64, VCRuntimeRegistryKey, 'Installed', Installed) or
    (Installed <> 1) or
    not RegQueryStringValue(HKEY_LOCAL_MACHINE_64, VCRuntimeRegistryKey, 'Version', InstalledVersion) then
  begin
    Log(Diagnostic);
    SuppressibleMsgBox(Diagnostic, mbError, MB_OK, IDOK);
    Exit;
  end;

  if (Copy(InstalledVersion, 1, 1) = 'v') or (Copy(InstalledVersion, 1, 1) = 'V') then
    Delete(InstalledVersion, 1, 1);
  if (Copy(RequiredVersion, 1, 1) = 'v') or (Copy(RequiredVersion, 1, 1) = 'V') then
    Delete(RequiredVersion, 1, 1);

  if not StrToVersion(InstalledVersion, InstalledVersionNumber) or
    not StrToVersion(RequiredVersion, RequiredVersionNumber) or
    (InstalledVersionNumber < RequiredVersionNumber) then
  begin
    Log(Diagnostic);
    SuppressibleMsgBox(Diagnostic, mbError, MB_OK, IDOK);
    Exit;
  end;

  Result := True;
end;
