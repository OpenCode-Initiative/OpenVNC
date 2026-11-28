; OpenVNC installer for Windows (Inno Setup 6).
;   ISCC.exe /DBinDir=<folder with the exes> /DAppVersion=0.8.1 openvnc.iss
#ifndef BinDir
  #define BinDir "..\..\target\release"
#endif
#ifndef AppVersion
  #define AppVersion "0.8.1"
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

[Files]
Source: "{#BinDir}\openvnc-server.exe"; DestDir: "{app}"; Flags: ignoreversion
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
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\setup.ps1"" -Install -Dir ""{app}"""; StatusMsg: "Configuring the server..."; Flags: runhidden waituntilterminated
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
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM openvnc-server.exe', '', SW_HIDE, ewWaitUntilTerminated, R);
  Result := '';
end;
