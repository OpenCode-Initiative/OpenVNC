# Post-install configuration of OpenVNC CentralServer (corporate gateway) on Windows.
#   windows-setup.ps1 -Install -Dir <install folder>
#   windows-setup.ps1 -Uninstall
param(
    [switch]$Install,
    [switch]$Uninstall,
    # the user did not allow the installer to change the firewall
    [switch]$NoFirewall,
    [string]$Dir = "$env:ProgramFiles\OpenVNC Server"
)
$ErrorActionPreference = 'Stop'
$Svc = 'OpenVNCManagement'
$Data = Join-Path $env:ProgramData 'OpenVNC Server'
$Config = Join-Path $Data 'server.toml'

if ($Uninstall) {
    if (Get-Service $Svc -ErrorAction SilentlyContinue) {
        sc.exe stop $Svc | Out-Null
        sc.exe delete $Svc | Out-Null
    }
    Get-NetFirewallRule -DisplayName 'OpenVNC Server (management)' -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule
    # the data (users, keys, audit) is kept
    exit 0
}
if (-not $Install) { throw 'use -Install or -Uninstall' }

New-Item -ItemType Directory -Force $Data | Out-Null
# only Administrators and SYSTEM can read the data (keys and database)
icacls $Data /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
$server = Join-Path $Dir 'openvnc-server.exe'
if (-not (Test-Path $Config)) {
    $text = @"
# OpenVNC CentralServer. Only this computer can reach it by default.
listen = "127.0.0.1:5899"
issuer = "https://127.0.0.1:5899"
state_dir = 'state'
"@
    [IO.File]::WriteAllText($Config, $text, (New-Object Text.UTF8Encoding $false))
}
& $server --config $Config init | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'init failed' }

$bin = "`"$server`" --config `"$Config`" service"
if (Get-Service $Svc -ErrorAction SilentlyContinue) {
    Set-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Services\$Svc" -Name ImagePath -Value $bin
} else {
    New-Service -Name $Svc -BinaryPathName $bin -DisplayName 'OpenVNC CentralServer' -StartupType Automatic | Out-Null
}
sc.exe failure $Svc reset= 86400 actions= restart/5000/restart/30000/restart/60000 | Out-Null
# firewall: only when the server listens beyond this computer
$text = Get-Content $Config -Raw
if (-not $NoFirewall) {
    Get-NetFirewallRule -DisplayName 'OpenVNC Server (management)' -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule
}
if (-not $NoFirewall -and $text -match '(?m)^\s*listen\s*=\s*"([^"]*):(\d+)"' -and $Matches[1] -notmatch '^(127\.|\[::1\])') {
    $port = [int]$Matches[2]
    $remote = @('LocalSubnet')
    if ($text -match '(?s)allowed_networks\s*=\s*\[(.*?)\]') {
        $nets = @([regex]::Matches($Matches[1], '"([^"]+)"') | ForEach-Object { $_.Groups[1].Value })
        if ($nets.Count) { $remote = $nets }
    }
    New-NetFirewallRule -DisplayName 'OpenVNC Server (management)' -Direction Inbound -Action Allow `
        -Protocol TCP -LocalPort $port -Program $server -RemoteAddress $remote | Out-Null
}
Restart-Service $Svc
