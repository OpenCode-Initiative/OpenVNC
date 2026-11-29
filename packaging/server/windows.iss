; OpenVNC Server (management server) installer for Windows (Inno Setup 6).
;   ISCC.exe /DBinDir=<folder with the exe> /DAppVersion=1.0.0 windows.iss
#ifndef BinDir
  #define BinDir "..\..\target\release"
#endif
#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

[Setup]
AppId={{B3A7C1E4-52D9-4F0B-9C68-2A7D5E1F8B34}
AppName=OpenVNC Server
AppVersion={#AppVersion}
AppPublisher=OpenCode Initiative
DefaultDirName={autopf}\OpenVNC Server
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputBaseFilename=OpenVNC-Server-Setup-{#AppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\..\assets\brand\openvnc.ico

[Files]
Source: "{#BinDir}\openvnc-server.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "windows-setup.ps1"; DestDir: "{app}"; Flags: ignoreversion

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\windows-setup.ps1"" -Uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "OpenVNCServerUninstall"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  R: Integer;
begin
  Exec(ExpandConstant('{sys}\sc.exe'), 'stop OpenVNCManagement', '', SW_HIDE, ewWaitUntilTerminated, R);
  Sleep(2000);
  Result := '';
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  R: Integer;
begin
  if CurStep <> ssPostInstall then
    Exit;
  if (not Exec('powershell.exe', '-NoProfile -ExecutionPolicy Bypass -File "' +
      ExpandConstant('{app}\windows-setup.ps1') + '" -Install -Dir "' + ExpandConstant('{app}') + '"',
      '', SW_HIDE, ewWaitUntilTerminated, R)) or (R <> 0) then
    SuppressibleMsgBox('The OpenVNC Server service could not be configured.', mbError, MB_OK, IDOK);
end;
