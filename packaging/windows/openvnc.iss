; OpenVNC (viewer, host and config) installer for Windows (Inno Setup 6).
;   ISCC.exe /DBinDir=<folder with the exes> /DAppVersion=0.11.0 /DAppArch=x86_64|arm64 openvnc.iss
#ifndef BinDir
  #define BinDir "..\..\target\release"
#endif
#ifndef AppVersion
  #define AppVersion "0.11.0"
#endif
#ifndef AppArch
  #define AppArch "x86_64"
#endif

[Setup]
AppId={{6F1D2C3B-8A4E-4C5D-9B7A-0E1F2A3B4C5D}
AppName=OpenVNC Host and Viewer
AppVersion={#AppVersion}
AppPublisher=OpenCode Initiative
DefaultDirName={autopf}\OpenVNC
DefaultGroupName=OpenVNC
PrivilegesRequired=admin
#if AppArch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
OutputBaseFilename=OpenVNC-{#AppVersion}-windows-{#AppArch}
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
; the viewer shortcut was "OpenVNC Client" up to 1.1
Type: files; Name: "{group}\OpenVNC Client.lnk"
Type: files; Name: "{autodesktop}\OpenVNC Client.lnk"

[Files]
Source: "{#BinDir}\openvnc-host.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\openvnc.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\openvnc-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#BinDir}\openvnc-config.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "setup.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\OpenVNC Viewer Client"; Filename: "{app}\openvnc-desktop.exe"
Name: "{group}\OpenVNC Config"; Filename: "{app}\openvnc-config.exe"
Name: "{group}\Uninstall OpenVNC"; Filename: "{uninstallexe}"
Name: "{autodesktop}\OpenVNC Viewer Client"; Filename: "{app}\openvnc-desktop.exe"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked
Name: "firewall"; Description: "Allow OpenVNC Host through the Windows Firewall (needed to connect to this computer and to find it on the network)"; GroupDescription: "Network access:"
; Kept apart and off by default: a new name, so an older install that had
; it on does not bring it back on its own (Inno Setup reuses past choices).
Name: "publicnet"; Description: "Allow on PUBLIC networks too (hotel, airport or cafe Wi-Fi). SECURITY RISK: anyone on the same network can try to connect to this computer, and only the password protects it. Only works with the firewall option above. NOT RECOMMENDED"; GroupDescription: "DANGER ZONE (insecure, leave off unless you know you need it):"; Flags: unchecked

[Run]
Filename: "{app}\openvnc-config.exe"; Description: "Configure the server now (wizard)"; Flags: postinstall nowait skipifsilent; Check: Unconfigured

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\setup.ps1"" -Uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "OpenVNCUninstall"

[Code]
var
  SetupArgs: String;
  Failed: Boolean;

// /NAME=value of the installer becomes --flag "value" of the setup command
procedure Add(Param, Flag: String);
var
  V: String;
begin
  V := ExpandConstant('{param:' + Param + '}');
  if V = '' then
    Exit;
  if (Pos('"', V) > 0) or (V[Length(V)] = '\') then
    RaiseException('Invalid value for /' + Param);
  SetupArgs := SetupArgs + ' --' + Flag + ' "' + V + '"';
end;

procedure CollectSetupArgs;
begin
  SetupArgs := '';
  Add('RCNETWORKS', 'rc-networks');
  Add('LANONLY', 'lan-only');
  Add('PORT', 'port');
  Add('NAME', 'name');
  Add('DISCOVERY', 'discovery');
  Add('PASSWORDFILE', 'password-file');
  Add('ADMINPASSWORDFILE', 'admin-password-file');
  Add('ASKBEFOREACCEPT', 'ask-before-accept');
  Add('VIEWONLY', 'view-only');
  Add('QUALITY', 'quality');
  Add('GAMEMODE', 'game-mode');
  Add('AUDIO', 'audio');
  Add('FILESSEND', 'files-send');
  Add('FILESRECEIVE', 'files-receive');
  Add('FILESROOT', 'files-root');
  Add('IDLEMINUTES', 'idle-minutes');
  Add('LOGDAYS', 'log-days');
  Add('SERVERURL', 'server-url');
  Add('MACHINEID', 'machine-id');
  Add('MACHINESECRETFILE', 'machine-secret-file');
  Add('SERVERCA', 'server-ca');
  Add('REQUIRESERVER', 'require-server');
end;

// public networks are a security risk: ask again before accepting them
function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if (CurPageID = wpSelectTasks) and WizardIsTaskSelected('publicnet') and
    WizardIsTaskSelected('firewall') then
    Result := MsgBox('Allowing OpenVNC Host on public networks lets anyone on the same ' +
      'network (hotel, airport, cafe Wi-Fi) try to connect to this computer. ' +
      'Only the password protects it.' + #13#10#13#10 +
      'Keep this option?', mbConfirmation, MB_YESNO or MB_DEFBUTTON2) = IDYES;
end;

function GetCustomSetupExitCode: Integer;
begin
  if Failed then
    Result := 10
  else
    Result := 0;
end;

function RunOk(FileName, Params: String): Boolean;
var
  R: Integer;
begin
  Result := Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, R) and (R = 0);
end;

function InitializeSetup: Boolean;
begin
  CollectSetupArgs;
  Result := True;
end;

function Unconfigured: Boolean;
begin
  Result := SetupArgs = '';
end;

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
  Script, Config: String;
  Ok: Boolean;
begin
  if CurStep <> ssPostInstall then
    Exit;
  WizardForm.StatusLabel.Caption := 'Configuring the host...';
  Script := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\setup.ps1') +
    '" -Install -Dir "' + ExpandConstant('{app}') + '"';
  if not WizardIsTaskSelected('firewall') then
    Script := Script + ' -NoFirewall'
  else if WizardIsTaskSelected('publicnet') then
    Script := Script + ' -PublicNetworks';
  Config := ExpandConstant('{commonappdata}\OpenVNC\openvnc.toml');
  Ok := RunOk('powershell.exe', Script);
  // unattended configuration, then the firewall and the service follow it
  if Ok and (SetupArgs <> '') then
    Ok := RunOk(ExpandConstant('{app}\openvnc-host.exe'), '--config "' + Config + '" setup --quiet' + SetupArgs)
      and RunOk('powershell.exe', Script + ' -ApplyRules');
  if not Ok then
  begin
    Failed := True;
    SuppressibleMsgBox('The OpenVNC Host service could not be configured.' + #13#10 +
      'Details: ' + ExpandConstant('{commonappdata}\OpenVNC\setup.log'), mbError, MB_OK, IDOK);
  end;
end;
