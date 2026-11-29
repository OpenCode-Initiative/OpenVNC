; OpenVNC installer for Windows (Inno Setup 6).
;   ISCC.exe /DBinDir=<folder with the exes> /DAppVersion=1.0.0 openvnc.iss
#ifndef BinDir
  #define BinDir "..\..\target\release"
#endif
#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

[Setup]
AppId={{6F1D2C3B-8A4E-4C5D-9B7A-0E1F2A3B4C5D}
AppName=OpenVNC
AppVersion={#AppVersion}
AppPublisher=OpenCode Initiative
DefaultDirName={autopf}\OpenVNC
DefaultGroupName=OpenVNC
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputBaseFilename=OpenVNC-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\..\assets\brand\openvnc.ico
CloseApplications=force
UninstallDisplayIcon={app}\openvnc-desktop.exe

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[InstallDelete]
; the host was called openvnc-server.exe up to 0.x
Type: files; Name: "{app}\openvnc-server.exe"

[Files]
Source: "{#BinDir}\openvnc-host.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\openvnc.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\openvnc-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\openvnc-config.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "setup.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\OpenVNC Client"; Filename: "{app}\openvnc-desktop.exe"
Name: "{group}\OpenVNC Config"; Filename: "{app}\openvnc-config.exe"
Name: "{group}\Uninstall OpenVNC"; Filename: "{uninstallexe}"
Name: "{autodesktop}\OpenVNC Client"; Filename: "{app}\openvnc-desktop.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked

[Run]
Filename: "{app}\openvnc-config.exe"; Description: "Configure the server now (wizard)"; Flags: postinstall nowait skipifsilent

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\setup.ps1"" -Uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "OpenVNCUninstall"

[Code]
// Stops the server before copying (the .exe in use would block the update)
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  R: Integer;
begin
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop OpenVNCServer', '', SW_HIDE, ewWaitUntilTerminated, R);
  Sleep(2000);
  Exec(ExpandConstant('{sys}\schtasks.exe'), '/End /TN "OpenVNC Server"', '', SW_HIDE, ewWaitUntilTerminated, R);
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM openvnc-host.exe', '', SW_HIDE, ewWaitUntilTerminated, R);
  Result := '';
end;

// Runs setup.ps1 here, not in [Run], which ignores the exit code
procedure CurStepChanged(CurStep: TSetupStep);
var
  R: Integer;
  Params: String;
begin
  if CurStep <> ssPostInstall then
    Exit;
  WizardForm.StatusLabel.Caption := 'Configuring the server...';
  Params := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\setup.ps1') +
    '" -Install -Dir "' + ExpandConstant('{app}') + '"';
  if (not Exec('powershell.exe', Params, '', SW_HIDE, ewWaitUntilTerminated, R)) or (R <> 0) then
    SuppressibleMsgBox('The OpenVNC Server service could not be configured.' + #13#10 +
      'Details: ' + ExpandConstant('{commonappdata}\OpenVNC\setup.log'), mbError, MB_OK, IDOK);
end;
