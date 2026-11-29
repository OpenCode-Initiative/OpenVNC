# Post-install configuration of OpenVNC Server on Windows (runs elevated).
#
#   setup.ps1 -Install   -Dir <install folder>
#   setup.ps1 -Uninstall
#
# On install: writes the base config (only if missing, with no password: the
# "OpenVNC Config" wizard sets it), restricts the data folder to
# Administrators and SYSTEM, generates the TLS certificate, opens the ports in
# the firewall and creates the OpenVNCServer service (LocalSystem, automatic start).
# The service runs in session 0, with no screen: it launches a helper in the
# console session, which reaches the desktop, the login screen and UAC.
# The install is logged to %ProgramData%\OpenVNC\setup.log (no secrets).
param(
    [switch]$Install,
    [switch]$Uninstall,
    # recreates the firewall rules from the configuration (unattended setup)
    [switch]$ApplyRules,
    # the user did not allow the installer to change the firewall
    [switch]$NoFirewall,
    # also on networks Windows marks as public (still limited to the allowed addresses)
    [switch]$PublicNetworks,
    [string]$Dir = "$env:ProgramFiles\OpenVNC",
    [int]$Port = 5900
)
$ErrorActionPreference = 'Stop'
$Data = Join-Path $env:ProgramData 'OpenVNC'
$State = Join-Path $Data 'state'
$Config = Join-Path $Data 'openvnc.toml'
$Cred = Join-Path $Data 'credenciais.txt'
$Task = 'OpenVNC Server'   # scheduled task from previous versions
$Svc = 'OpenVNCServer'
$Rule = 'OpenVNC Server'
# exact names: "OpenVNC Server*" would also match the management server's rule
$RuleNames = @($Rule, "$Rule (QUIC)", "$Rule (discovery)")

# UTF-8 without BOM (Windows PowerShell 5.1 writes a BOM, which TOML rejects)
function Write-Utf8([string]$Path, [Parameter(ValueFromPipeline)][string]$Text) {
    process { [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding $false)) }
}

if ($Uninstall) {
    if (Get-Service $Svc -ErrorAction SilentlyContinue) {
        sc.exe stop $Svc | Out-Null
        sc.exe delete $Svc | Out-Null
    }
    Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue
    Get-Process openvnc-host -ErrorAction SilentlyContinue | Stop-Process -Force
    Get-NetFirewallRule -DisplayName $RuleNames -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    exit 0
}
if (-not $Install) { throw 'use -Install or -Uninstall' }

New-Item -ItemType Directory -Force $State | Out-Null
# only Administrators and SYSTEM can read the data folder (password, TLS key, tokens)
icacls $Data /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
# the installer runs this hidden: the log is how a failure can be diagnosed
Start-Transcript -Path (Join-Path $Data 'setup.log') -Force | Out-Null

$server = Join-Path $Dir 'openvnc-host.exe'
$Native = $Port + 1
# previous versions stored the password in plain text in a separate file
Remove-Item $Cred -Force -ErrorAction SilentlyContinue
if (-not (Test-Path $Config)) {
    @"
# OpenVNC Server. Use "OpenVNC Config" to adjust it.
listen = "0.0.0.0:$Port"
native_listen = "0.0.0.0:$Native"
capture = "native"
require_tls = true
pairing = true
view_only = false
lan_only = true
state_dir = '$State'
name = "$env:COMPUTERNAME"
# the server only starts after the wizard
setup_done = false
"@ | Write-Utf8 $Config
}

# configs from previous versions had no view_only (default: view only)
if (-not (Select-String -Path $Config -Pattern '^\s*view_only\s*=' -Quiet)) {
    Add-Content -Path $Config -Encoding ascii -Value "`n# Allows controlling the mouse and keyboard.`nview_only = false"
}

# TLS certificate created at install time (the wizard shows the fingerprint)
$env:OPENVNC_SERVER_DIR = $State
& $server --config $Config fingerprint | Out-Null

# firewall: initial rules for the local network until the wizard has run.
# After it, the chosen rules are kept, but repointed to the current program
# (the host was renamed, and old rules blocked every connection).
function Add-DiscoveryRule([string[]]$Profiles) {
    # answers searches for this computer's ID
    New-NetFirewallRule -DisplayName "$Rule (discovery)" -Direction Inbound -Action Allow -Protocol UDP `
        -LocalPort 5902 -Program $server -Profile $Profiles -RemoteAddress LocalSubnet | Out-Null
}

$SetupDone = Select-String -Path $Config -Pattern '^\s*setup_done\s*=\s*true' -Quiet
if (-not $NoFirewall) {
    $Remote = @('LocalSubnet')
    $Profiles = @('Private', 'Domain')
    $text = Get-Content $Config -Raw
    if ($ApplyRules -or $SetupDone) {
        if ($text -match '(?m)^\s*listen\s*=\s*"[^"]*:(\d+)"') { $Port = [int]$Matches[1]; $Native = $Port + 1 }
        if ($text -match '(?m)^\s*lan_only\s*=\s*false') { $Profiles = @('Any') }
        if ($text -match '(?s)allowed_networks\s*=\s*\[(.*?)\]') {
            $nets = @([regex]::Matches($Matches[1], '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
            if ($nets.Count) { $Remote = $nets }
        }
    }
    if ($PublicNetworks) { $Profiles = @('Any') }

    $current = Get-NetFirewallRule -DisplayName $Rule -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($SetupDone -and -not $ApplyRules -and $current) {
        Get-NetFirewallRule -DisplayName $RuleNames -ErrorAction SilentlyContinue |
            Set-NetFirewallRule -Program $server
        if (-not (Get-NetFirewallRule -DisplayName "$Rule (discovery)" -ErrorAction SilentlyContinue)) {
            Add-DiscoveryRule @("$($current.Profile)" -split ',\s*')
        }
        if ($PublicNetworks) {
            Get-NetFirewallRule -DisplayName $RuleNames | Set-NetFirewallRule -Profile Any
        }
    } else {
        Get-NetFirewallRule -DisplayName $RuleNames -ErrorAction SilentlyContinue | Remove-NetFirewallRule
        New-NetFirewallRule -DisplayName $Rule -Direction Inbound -Action Allow -Protocol TCP `
            -LocalPort $Port, $Native -Program $server -Profile $Profiles `
            -RemoteAddress $Remote | Out-Null
        New-NetFirewallRule -DisplayName "$Rule (QUIC)" -Direction Inbound -Action Allow -Protocol UDP `
            -LocalPort $Native -Program $server -Profile $Profiles `
            -RemoteAddress $Remote | Out-Null
        Add-DiscoveryRule $Profiles
    }
}

# previous versions started the server through a scheduled task at logon
Unregister-ScheduledTask -TaskName $Task -Confirm:$false -ErrorAction SilentlyContinue

# system service; the helper in the console session shows the tray icon.
# Not "sc.exe create": Windows PowerShell 5.1 does not escape the quotes inside
# an argument, which splits binPath at the space in "Program Files".
$bin = "`"$server`" service --config `"$Config`""
if (Get-Service $Svc -ErrorAction SilentlyContinue) {
    sc.exe stop $Svc | Out-Null
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$Svc" -Name ImagePath -Value $bin
    Set-Service -Name $Svc -StartupType Automatic -DisplayName 'OpenVNC Host'
} else {
    New-Service -Name $Svc -BinaryPathName $bin -DisplayName 'OpenVNC Host' -StartupType Automatic | Out-Null
}
sc.exe description $Svc 'OpenVNC remote access: screen, keyboard and mouse of this machine.' | Out-Null
# restarts on its own after a failure: 5 s, 30 s, 60 s; resets the count after 1 day
sc.exe failure $Svc reset= 86400 actions= restart/5000/restart/30000/restart/60000 | Out-Null

# lets the service generate Ctrl+Alt+Del (SendSAS): 1 = services
$Pol = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
New-ItemProperty -Path $Pol -Name SoftwareSASGeneration -PropertyType DWord -Value 1 -Force | Out-Null

Get-Process openvnc-host -ErrorAction SilentlyContinue | Stop-Process -Force
# the service only starts after the wizard (setup_done = true)
if ($SetupDone) {
    Start-Service $Svc
}
Stop-Transcript | Out-Null
