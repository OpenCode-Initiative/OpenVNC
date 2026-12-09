; OpenVNC CentralServer (corporate gateway: Active Directory, centralized access and
; permissions) installer for Windows (Inno Setup 6).
;   ISCC.exe /DBinDir=<folder with the exe> /DAppVersion=0.11.0 /DAppArch=x86_64|arm64 windows.iss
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
AppId={{B3A7C1E4-52D9-4F0B-9C68-2A7D5E1F8B34}
AppName=OpenVNC CentralServer
AppVersion={#AppVersion}
AppPublisher=OpenCode Initiative
DefaultDirName={autopf}\OpenVNC Server
DisableProgramGroupPage=yes
PrivilegesRequired=admin
#if AppArch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
OutputBaseFilename=OpenVNC-CentralServer-{#AppVersion}-windows-{#AppArch}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupIconFile=..\..\assets\brand\openvnc.ico

[Files]
Source: "{#BinDir}\openvnc-server.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "windows-setup.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Tasks]
Name: "firewall"; Description: "Allow access from the network through the Windows Firewall (only when the server listens beyond this computer)"; GroupDescription: "Network access:"

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\windows-setup.ps1"" -Uninstall"; Flags: runhidden waituntilterminated; RunOnceId: "OpenVNCServerUninstall"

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
  Add('LISTEN', 'listen');
  Add('URL', 'url');
  Add('RCNETWORKS', 'rc-networks');
  Add('ADMINUSER', 'admin-user');
  Add('ADMINPASSWORDFILE', 'admin-password-file');
  Add('LDAPURL', 'ldap-url');
  Add('LDAPDOMAIN', 'ldap-domain');
  Add('LDAPNETBIOS', 'ldap-netbios');
  Add('LDAPBASEDN', 'ldap-base-dn');
  Add('LDAPBINDDN', 'ldap-bind-dn');
  Add('LDAPBINDPASSWORDFILE', 'ldap-bind-password-file');
  Add('LDAPCA', 'ldap-ca');
  Add('LDAPGROUP', 'ldap-group');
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
  Script, Config: String;
  Ok: Boolean;
begin
  if CurStep <> ssPostInstall then
    Exit;
  Script := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\windows-setup.ps1') +
    '" -Install -Dir "' + ExpandConstant('{app}') + '"';
  if not WizardIsTaskSelected('firewall') then
    Script := Script + ' -NoFirewall';
  Config := ExpandConstant('{commonappdata}\OpenVNC Server\server.toml');
  CollectSetupArgs;
  if ExpandConstant('{param:SKIPLDAPCHECK|0}') = '1' then
    SetupArgs := SetupArgs + ' --skip-ldap-check';
  Ok := RunOk('powershell.exe', Script);
  if Ok and (SetupArgs <> '') then
    Ok := RunOk(ExpandConstant('{app}\openvnc-server.exe'), '--config "' + Config + '" setup --quiet' + SetupArgs)
      and RunOk('powershell.exe', Script);
  if not Ok then
  begin
    Failed := True;
    SuppressibleMsgBox('The OpenVNC CentralServer service could not be configured.', mbError, MB_OK, IDOK);
  end;
end;
