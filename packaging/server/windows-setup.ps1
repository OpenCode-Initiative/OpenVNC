# Post-install configuration of OpenVNC Server (management) on Windows.
#   windows-setup.ps1 -Install -Dir <install folder>
#   windows-setup.ps1 -Uninstall
param(
    [switch]$Install,
    [switch]$Uninstall,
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
# OpenVNC Server. Only this computer can reach it by default.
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
    New-Service -Name $Svc -BinaryPathName $bin -DisplayName 'OpenVNC Server' -StartupType Automatic | Out-Null
}
sc.exe failure $Svc reset= 86400 actions= restart/5000/restart/30000/restart/60000 | Out-Null
Start-Service $Svc
