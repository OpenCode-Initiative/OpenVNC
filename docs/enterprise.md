# OpenVNC in the enterprise: local network, central authentication and auditing

This guide covers three common questions:

1. Can it run only inside the company network, with nothing on the internet?
2. Can it authenticate against the company directory (LDAP/AD, RADIUS, PAM, SSO)?
3. What gets recorded for auditing?

Short answer to all of them: yes. OpenVNC does not depend on any external,
cloud or vendor service. There is no telemetry, no online account and no
relay server.

To manage users, groups and per-machine permissions in one place, see the
[OpenVNC central server](central.md) (on-premises, no cloud).

## 1. 100% local operation

The server only listens on the configured ports (`listen` for RFB, 5900 by
default, and `native_listen` for the native TCP/QUIC protocol). It never opens
outbound connections. To restrict who can reach it:

```toml
# server config.toml
listen = "0.0.0.0:5900"
native_listen = "0.0.0.0:5901"

# only accept these networks (CIDR, IPv4 and IPv6; a bare IP counts as /32 or /128)
allowed_networks = ["10.0.0.0/8", "192.168.10.0/24", "fd00::/8"]

# simple alternative: private networks only (RFC 1918, link-local, ULA, loopback)
lan_only = true

require_tls = true
max_clients = 2
```

Network rules:

- `allowed_networks` takes precedence. If set, any IP outside it is rejected
  before any protocol exchange (event `rejected`, reason `lan_only`).
- An IPv4-mapped IPv6 address (`::ffff:10.1.2.3`) is treated as the IPv4 address.
- For outside access, use the company VPN. Do not expose the port to the internet.
- Complement it with the system firewall: the two layers are independent.

## 2. Authentication against the company directory (`auth_command`)

Instead of embedding LDAP, Kerberos or SAML clients in the server (more exposed
network code, more dependencies), OpenVNC delegates the decision to a program
chosen by the company. It is the same model as `pam_exec`, `checkpassword` and
several mail servers.

```toml
require_tls = true              # required: the password only travels inside TLS
auth_command = ["/usr/local/libexec/openvnc-auth-ldap"]
auth_timeout_secs = 10          # default 10
```

Program contract:

| Item | How it works |
|---|---|
| User | environment variable `OPENVNC_USER` (no control characters, up to 256 bytes) |
| Origin | environment variable `OPENVNC_PEER` (client `ip:port`) |
| Password | standard input, with no trailing newline. It never goes on the command line, so it does not show up in `ps` or in Task Manager |
| Decision | exit code `0` accepts. Any other code, a failure to start or a timeout rejects (fail closed) |
| Time | after `auth_timeout_secs` the process is killed and the login rejected |
| Output | stdout is ignored; stderr goes to the diagnostic log (never to the audit log) |

The server refuses to start with `auth_command` but without `require_tls`.

How clients use it:

- **Desktop client:** fill in user and password on the connection screen. Users
  starting with `dev-` are treated as paired devices (token).
- **RFB/VeNCrypt (X509Plain):** any VNC client with VeNCrypt sends user and
  password. The reserved user `openvnc` still works for the server's local
  password, and paired device IDs still work for tokens.
- **Native protocol:** `PASSWORD` method with the user filled in.

### Example: LDAP or Active Directory

```sh
#!/bin/sh
# /usr/local/libexec/openvnc-auth-ldap
# Accepts if the bind with the user's credentials works and the user is in the group.
set -eu
case "$OPENVNC_USER" in *[!A-Za-z0-9._-]*) exit 1;; esac   # no DN injection
PASSFILE=$(mktemp); trap 'rm -f "$PASSFILE"' EXIT
cat > "$PASSFILE"
ldapwhoami -x -ZZ -H ldap://dc1.company.local \
  -D "$OPENVNC_USER@company.local" -y "$PASSFILE" >/dev/null 2>&1 || exit 1
# optional: require the "Remote-Support" group
ldapsearch -x -ZZ -H ldap://dc1.company.local -D "$OPENVNC_USER@company.local" -y "$PASSFILE" \
  -b "dc=company,dc=local" \
  "(&(sAMAccountName=$OPENVNC_USER)(memberOf=CN=Remote-Support,OU=Groups,DC=company,DC=local))" dn \
  | grep -q '^dn:'
```

Use `-ZZ` (mandatory StartTLS) or `ldaps://`. Never bind in clear text.

### Example: RADIUS (including push/OTP MFA)

```sh
#!/bin/sh
set -eu
PASS=$(cat)
printf 'User-Name = "%s"\nUser-Password = "%s"\n' "$OPENVNC_USER" "$PASS" \
  | radclient -t 8 radius.company.local:1812 auth "$(cat /etc/openvnc/radius.secret)" \
  | grep -q 'Access-Accept'
```

Raise `auth_timeout_secs` to leave room for the MFA approval (for example 30).

### Example: PAM (local system accounts or SSSD)

With `pamtester` installed and a `/etc/pam.d/openvnc` service:

```sh
#!/bin/sh
exec pamtester openvnc "$OPENVNC_USER" authenticate
```

(`pamtester` reads the password from standard input).

### Windows (Active Directory)

`auth_command` accepts any executable. Example with PowerShell:

```toml
auth_command = ["powershell", "-NoProfile", "-NonInteractive", "-File", "C:\\OpenVNC\\auth-ad.ps1"]
```

```powershell
# auth-ad.ps1
$pw = [Console]::In.ReadToEnd()
Add-Type -AssemblyName System.DirectoryServices.AccountManagement
$ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Domain', 'company.local')
if (-not $ctx.ValidateCredentials($env:OPENVNC_USER, $pw)) { exit 1 }
$u = [System.DirectoryServices.AccountManagement.UserPrincipal]::FindByIdentity($ctx, $env:OPENVNC_USER)
if (-not $u.IsMemberOf($ctx, 'SamAccountName', 'Remote-Support')) { exit 1 }
exit 0
```

### Who can access which machine (controlled by AD)

The same script can decide per machine: create one AD group per computer (or
per department) and have the script require the group of the machine it runs
on. That way permission is granted and revoked only in AD, without touching the
servers.

```powershell
# auth-ad.ps1, per-machine variant: requires the VNC-<COMPUTER-NAME> group
# or the general VNC-All group
$pw = [Console]::In.ReadToEnd()
Add-Type -AssemblyName System.DirectoryServices.AccountManagement
$ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Domain', 'company.local')
if (-not $ctx.ValidateCredentials($env:OPENVNC_USER, $pw)) { exit 1 }
$u = [System.DirectoryServices.AccountManagement.UserPrincipal]::FindByIdentity($ctx, $env:OPENVNC_USER)
if ($null -eq $u) { exit 1 }
foreach ($g in @("VNC-$env:COMPUTERNAME", 'VNC-All')) {
  if ($u.IsMemberOf($ctx, 'SamAccountName', $g)) { exit 0 }
}
exit 1
```

With GPO, the same `config.toml` and the same script go to every machine. The
AD user name is written to the audit log (`user_auth`) and shows up in the
approval prompt (section 4).

### SSO (OIDC, SAML, Entra ID, Okta, Keycloak)

#### Native OIDC with device code (recommended)

The server directly validates an OIDC `id_token` issued by the company's
provider (Entra ID, Okta, Keycloak, Google Workspace, Authentik and the like).
The client uses the device code flow (RFC 8628): it shows a URL and a short
code, the user signs in through the browser (with the provider's MFA and
conditional access) and the client receives the token. It only works on the
native protocol (`native_listen`); regular RFB clients keep using a password or
`auth_command`.

```toml
# server config.toml
require_tls = true                 # required with OIDC
native_listen = "0.0.0.0:5901"     # required with OIDC
oidc_issuer = "https://login.company.local/realms/it"   # https required
oidc_client_id = "openvnc"         # public client with device grant
oidc_scope = "openid profile email"          # default
oidc_user_claim = "preferred_username"       # default; Entra: "upn" or "email"
oidc_groups_claim = "groups"                 # default; Entra: "groups" or "roles"
oidc_allowed_groups = ["support"]            # empty = any user of the provider
# oidc_ca = "C:/OpenVNC/internal-ca.pem"     # extra CA for the provider (optional)
```

What the server checks on each token: RS256 or ES256 signature against the
provider's JWKS (discovered at `/.well-known/openid-configuration`, reloaded at
most once per minute when a new `kid` appears), `iss` equal to the configured
one, `aud` containing the `client_id` (and `azp`, if present), `exp`, `nbf` and
`iat` with 60 s of tolerance, the required group and the user. A token can only
be used once (replay protection until `exp`). Only HTTPS is accepted for the
provider (HTTP only on loopback, for tests), and redirects are not followed.

On the provider: create a **public** client with the *OAuth 2.0 Device
Authorization Grant* enabled and a mapper that puts the groups in the
`id_token`. In Entra ID, enable "Allow public client flows" in the app
registration and configure the "groups claim" (or use app roles with
`oidc_groups_claim = "roles"`). In Okta, create a "Native" app with the "Device
Authorization" grant. In Keycloak, enable "OAuth 2.0 Device Authorization
Grant" on the client and add the "Group Membership" mapper (without full path).

On the client:

```sh
openvnc native server:5901 --sso              # shows URL and code
openvnc native server:5901 --sso --sso-ca internal-ca.pem
```

In the desktop client: under **Advanced options**, check **Sign in with your company
account (SSO)** (requires a TLS security option). If the provider uses an
internal CA, provide the PEM in **SSO provider CA (optional)**. When connecting, the
window shows the address and the code; after approval in the browser the
session opens in a tab, over the native protocol (file port, by default the VNC
port + 1). The **Cancel** button stops the wait.

Auditing: `oidc_auth` (peer, user) on success and `oidc_auth_failed` (peer,
reason) on rejection; the token is never recorded.

#### Bridges for SAML and providers without device grant

For SSO over SAML or providers without the device flow, two approaches work
with `auth_command`:

1. **One-time password issued by the SSO portal.** The user signs in to the
   company portal (authenticated via SSO), receives a short code valid for a
   few minutes and types that code as the password in OpenVNC. The
   `auth_command` queries the portal (`curl` to an internal API) to validate
   the user/code pair. That way SSO, MFA and conditional access policies stay
   in the identity provider.
2. **Provider with an LDAP or RADIUS interface.** Entra ID Domain Services,
   Okta LDAP Interface, Keycloak with LDAP federation, JumpCloud and the like
   expose LDAP or RADIUS. Use the examples above.

Validating the code with the portal (skeleton):

```sh
#!/bin/sh
set -eu
CODE=$(cat)
curl -fsS --max-time 8 --cacert /etc/openvnc/portal-ca.pem \
  -H "Authorization: Bearer $(cat /etc/openvnc/portal.token)" \
  --data-urlencode "user=$OPENVNC_USER" --data-urlencode "code=$CODE" \
  --data-urlencode "peer=$OPENVNC_PEER" \
  https://access.company.local/api/openvnc/verify >/dev/null
```

### Kerberos

RFB does not carry Kerberos/GSSAPI tickets, so passwordless login (Windows
session ticket) is not supported. What works is validating user and password
against the KDC through `auth_command`:

```sh
#!/bin/sh
# /usr/local/libexec/openvnc-auth-krb5
set -eu
case "$OPENVNC_USER" in *[!A-Za-z0-9._-]*|"") exit 1;; esac
export KRB5CCNAME="MEMORY:openvnc-$$"
# kinit (MIT) reads the password from stdin; the in-memory cache is gone when the process exits
kinit "$OPENVNC_USER@COMPANY.LOCAL" >/dev/null 2>&1
```

Tested against an MIT KDC (Debian, krb5 1.21): right password accepted; wrong
password, nonexistent user and user containing `;` rejected. On Heimdal (macOS,
FreeBSD) replace the line with `kinit --password-file=STDIN ...`. On Windows,
the Active Directory example above already authenticates through the domain's
Kerberos.

### Best practices for the authentication program

- Run the server under an unprivileged service account; the program inherits
  that account.
- Validate `OPENVNC_USER` against an allowlist of characters before building
  LDAP filters, DNs or commands.
- Never write the password to a log, a persistent file or a command argument.
- Protect secret files (`radius.secret`, tokens) with 0600 permissions.
- Test rejection: wrong password, user outside the group, directory down.

## 3. Brute-force protection

For every method (local password, token, `auth_command`) and on both
protocols:

- after 5 consecutive failures from the same IP, it is blocked for 30 seconds;
- each new failure doubles the block, up to 15 minutes;
- while blocked, the connection is rejected right at accept (event
  `rejected`, reason `lockout`), without even testing the password;
- an accepted login resets the counter; old failures (more than 1 hour) are forgotten;
- the table is capped (10 thousand IPs) so it cannot become a memory exhaustion vector.

The `auth_command` should still have its own account lockout policy in the
directory (the AD default already does this).

## 4. Approval by whoever is at the machine

`ask_before_accept = true` (default in the Windows install) shows a prompt on
the accessed computer and only lets the session through if someone accepts.
Useful for technical support with the user present. On Windows the prompt comes
from the tray; on macOS from a system dialog (`osascript`); on Linux from
`zenity` or `kdialog`. In all cases, if nobody answers within the deadline, the
connection is rejected (fail closed). `allow_attended` defines what to do when
there is nobody to approve.

Approval happens after authentication, so the prompt shows who is asking:
`joao.silva de 10.1.2.3:51234` for directory accounts (`auth_command`) or the
paired device name; with the server's single password, only the address. The
prompt waits 30 s; OpenVNC clients wait 45 s for the answer, so a single
approval is enough (there are no repeated requests while the user decides).

## 5. Audit log

File `audit.log` in the state directory (or `audit_log` in the configuration),
one JSON line per event, with `ts` in Unix seconds (UTC). Example: `{"ts":1764115200,"event":"auth_failed","peer":"10.1.2.3:51234","reason":"wrong password"}`. Passwords, tokens and screen
content are never recorded.

| Event | When | Main fields |
|---|---|---|
| `server_start` | server started | `listen`, `tls` (`required`, `offered`, `off`) |
| `connect` | TCP connection accepted | `peer` |
| `rejected` | connection rejected before authentication | `peer`, `reason` (`lan_only`, `max_clients`, `lockout`, `local_user`) |
| `tls` | TLS handshake completed | `peer`, `subtype` |
| `auth_ok` | authentication accepted (native) | `peer`, `user` |
| `auth_failed` | authentication rejected | `peer`, `reason` |
| `password_auth` / `password_auth_failed` | local password (user `openvnc`) accepted or rejected | `peer`, `user` |
| `user_auth` | `auth_command` accepted | `peer`, `user` |
| `user_auth_failed` | `auth_command` rejected | `peer`, `user`, `reason` |
| `device_auth` / `device_auth_failed` | paired device token accepted or rejected | `peer`, `device` |
| `oidc_auth` / `oidc_auth_failed` | OIDC SSO accepted or rejected (token never recorded) | `peer`, `user` or `reason` |
| `lockout` | IP became blocked | `peer`, `secs` |
| `session` | session started | `peer`, `encryption` |
| `device_paired` / `device_revoked` | pairing created or revoked | `device` |
| `file_received` / `file_offered` | file transfer | `peer`, name, size |
| `protocol_error` | client sent invalid data or abandoned the handshake | `peer`, `error` |
| `disconnect` | end of session | `peer` |

To centralize: ship the file to the SIEM (Splunk, Elastic, Graylog, Wazuh,
Sentinel) with each one's file collection agent (Filebeat, Fluent Bit, NXLog,
Wazuh agent). Each line is already a complete JSON document.
Recommendations:

- protect the file against writes by regular users (service account only);
- rotate it with `logrotate` or equivalent (`copytruncate` mode);
- create alerts for `lockout`, bursts of `auth_failed` and `rejected` with
  reason `lan_only` (someone from outside trying).

## 6. Central server only (`require_central`)

With `require_central = true` the machine accepts **only** tickets issued for
it by the [central server](central.md). Everything else is rejected, even if
configured: password (`password`, `password_hash`, `password_protected`),
paired devices, `auth_command`, passwordless access and OIDC tokens from
another issuer.

```toml
require_tls = true
native_listen = "0.0.0.0:5901"
oidc_issuer = "https://central.company.local"   # required
oidc_client_id = "openvnc"                      # required
central_machine_id = "m-0042"                   # required: this machine's id in the central server
require_central = true
```

- Without `oidc_issuer`, `oidc_client_id` or `central_machine_id` the server
  does not start and says which field is missing. `allow_no_auth` and
  `allow_attended` also prevent loading.
- A password or pairing left in the file only produces a warning in the log and
  is never offered.
- The ticket only travels over the native protocol. RFB connections (port 5900)
  are closed right after TCP.
- Each rejection goes to the audit log as `rejected` with
  `"reason":"require_central"` (on native, also with the requested `method`).
  The password is never recorded.

### Managing the machine with AD accounts (`central_manage`, `central_policy`)

Instead of sharing the admin password, let the central server say who may open
the settings or stop the server, and which settings each machine uses:

```toml
central_url = "https://central.company.local"
central_machine_id = "m-0042"
central_secret_env = "OPENVNC_CENTRAL_SECRET"
central_manage = true    # settings and "Stop the server": central sign-in
central_policy = true    # settings from `openvnc-server policy`
```

On the central server, `openvnc-server manage-grant --group support
--machine '*'` and `openvnc-server policy set --machine '*' view_only true`.
Each attempt to manage is audited with the AD account. Keep an admin password
as the emergency route for when the central server is down. Details in
[central.md](central.md#managing-machines-from-the-central-server).

## 7. Windows service

The installer creates the **OpenVNCServer** service (LocalSystem, automatic
start) in place of the scheduled task from previous versions, which is
removed.

Configuration file: without `--config`, the server looks for the
`OPENVNC_CONFIG` variable and then the platform's default path:

| System | Default path |
|---|---|
| Windows | `%ProgramData%\OpenVNC\openvnc.toml` |
| Linux | `/etc/openvnc/openvnc.toml` |
| macOS | `/Library/Application Support/OpenVNC/openvnc.toml` |

If none exists, the built-in defaults apply. The log says which file was used.
A configuration error shows up in a message box when `openvnc-host.exe` is
opened outside a terminal, and always on standard error.

### How it works

The service runs in session 0, which has no screen. It only supervises: it
launches a helper (`openvnc-host.exe --config ... --session-helper`) in the
console session, with a copy of the SYSTEM token. The helper captures the
screen, injects keyboard and mouse and listens on the ports. It **has no user
interface at all**: no window, menu or dialog box runs as SYSTEM.

The tray is a separate process (`openvnc-host.exe --tray-agent`), launched by
the service with the **token of the user logged on** to the console
(`WTSQueryUserToken`, the user's own environment, desktop `winsta0\default`).
With no user logged on there is no tray. If it dies, it is relaunched with
increasing backoff; on a session switch it is stopped and starts in the new
session, and it appears when someone logs on.

Tray and helper talk only over a local named pipe
(`\\.\pipe\OpenVNC.Tray.<session>`):

- Created by the helper, single instance, rejecting remote clients, with a DACL
  that only allows SYSTEM and the session user (the user cannot create
  instances). The helper checks that the client is in the same session and has
  the same user; the tray checks that the pipe owner is SYSTEM and connects at
  identification level.
- Messages have a maximum size (64 KiB; 64 MiB for a file) and everything that
  arrives is strictly validated.
- **Status:** name, port, connected clients, file sending and admin password.
- **Approval** (`ask_before_accept`): the helper publishes the question and the
  tray shows the Yes/No box. 30 s deadline. **Fail closed:** with no tray
  connected, no answer, or the tray dying midway, the connection is denied and
  the reason goes to the log.
- **Send file:** the tray opens and reads the file with the user's token and
  sends the content (up to 64 MiB). The helper sanitizes the name and writes a
  copy to `<state_dir>\outbox`; it never opens a path chosen by the user.
- "Open OpenVNC client" and "Settings..." open as the user. "Stop the server"
  opens `openvnc-config.exe --stop`, as the user: without elevation it asks for
  UAC and reopens elevated; the elevated copy checks the admin password (if
  any) or, with `central_manage = true`, a sign-in to the central server with
  an account allowed to manage the machine, and stops the service with
  `sc.exe stop`. A declined UAC prompt, or a
  failure to stop, shows a clear error (no pretending it stopped).

Who can talk to the pipe (protection against tray impersonation):

- For each client, the helper checks: same session, same user SID, **same
  executable** as the helper (`QueryFullProcessImageNameW`, canonical path) and
  **same parent process** (the service). The helper keeps a handle to the
  service open, so the PID cannot be reused. A user program (even a copy of
  `openvnc-host.exe` opened by hand) has a different parent and is rejected
  with `pipe client refused` in `helper.log`. If the helper cannot
  identify its own parent, the pipe is not even created (fail closed).
- The tray is created with its own DACL: SYSTEM gets everything; the user can
  only synchronize, query basic information and terminate (no implicit owner
  `READ_CONTROL`/`WRITE_DAC`). Another process of the same user cannot read the
  tray's memory, inject code or duplicate its handles.
- **Logoff and logon** (even with the same session number): the service stops
  the old user's tray and launches another one with the new token. The helper
  watches the session user every 2 s; if the SID changes, it drops the client
  and recreates the pipe with the new user's DACL.

Remaining limitations: the user can still terminate the tray (it is
relaunched); threads created later by the tray itself use the token's default
DACL; an administrator with `SeDebugPrivilege` bypasses the DACLs; on a user
switch there may be one extra (harmless) pipe recreation. The `--tray` mode
outside the service works as before (a single process, with the token of
whoever opened it).

- **Login screen and UAC:** the helper follows the input desktop (`Default`,
  `Winlogon`, UAC prompt) and recreates the capture when it changes.
- **Ctrl+Alt+Del:** Ctrl+Alt+Del coming from the client calls `SendSAS`. The
  installer writes the policy
  `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
  `SoftwareSASGeneration = 1` (services can generate the sequence). Without it
  Windows ignores the request. If `SendSAS` is refused, the helper logs it in
  `helper.log`, sends a notice to the client ("Server notice" window in the
  desktop client) and the tray shows the same notice once.
- **Session switch** (fast user switching, logoff, RDP taking over the
  console): the helper is stopped and another one starts in the new session.
  **Open connections drop** and the client has to reconnect.
- If the helper dies, the service relaunches it with increasing backoff (1 s up
  to 60 s). If the service itself fails, the SCM restarts it (5 s, 30 s, 60 s).
- The service is only started after the "OpenVNC Config" wizard
  (`setup_done = true`).

### Install, operate and troubleshoot

```powershell
# what the installer does (setup.ps1 -Install)
sc.exe create OpenVNCServer binPath= "\"C:\Program Files\OpenVNC\openvnc-host.exe\" service --config \"C:\ProgramData\OpenVNC\openvnc.toml\"" start= auto
sc.exe failure OpenVNCServer reset= 86400 actions= restart/5000/restart/30000/restart/60000

sc.exe query OpenVNCServer        # status
sc.exe stop OpenVNCServer
sc.exe start OpenVNCServer
```

- Logs: `C:\ProgramData\OpenVNC\logs\service.log` (supervisor) and
  `helper.log` (helper). Above 5 MB they are renamed to `.old`.
  `RUST_LOG=debug` in the service environment gives more detail.
- `openvnc-host.exe service` typed in the console fails with a message: it
  only runs through the Service Control Manager. To test by hand, stop the
  service and run `openvnc-host.exe --config C:\ProgramData\OpenVNC\openvnc.toml`.
- Uninstalling (`setup.ps1 -Uninstall`) stops and deletes the service. On
  upgrade, the installer stops the service before copying the files.

Caveats: the helper runs as SYSTEM (the tray does not). That is why the state
folder is `C:\ProgramData\OpenVNC\state` (set `state_dir`), writable only by
Administrators and SYSTEM, and access to the tray's admin menu should be
protected by `admin_password_hash`. The file explorer and file transfer, served
by the helper, run impersonating the user logged on to the console (that user's
NTFS permissions, root in that user's profile) and are refused with no user
logged on; `files_access = "folders"` with `files_roots` still restricts further.
The `jti` cache lives in `<state_dir>\oidc-replay`.

### Manual service tests

These need a real Windows machine with the service installed (they do not run
in CI). Watch `C:\ProgramData\OpenVNC\logs\helper.log` and `service.log`.

1. **Files as the user.** Logged on as a regular user, connect with the desktop
   client and open the Explorer: the root must be `C:\Users\<user>`. Try to
   open `C:\Windows\System32\config` and `C:\Users\<other>` (with
   `files_access = "all"`): access denied. Send a file: it arrives in
   `<profile>\Downloads\OpenVNC` owned by the user (`icacls`/properties).
   Create a junction to `C:\Windows` in the profile (`mklink /J`) and try to
   follow it: refused.
2. **No user.** Log off and connect at the login screen: the explorer is not
   offered and file sending is refused; the log shows
   `files disabled for this connection`.
3. **User switch during the connection.** With the explorer open, log off and
   log on as another user: subsequent operations are refused
   ("the session user changed").
4. **Ctrl+Alt+Del refused.** Delete `SoftwareSASGeneration` (or set it to 0),
   restart the service and send Ctrl+Alt+Del from the client: the client shows
   the "Server notice" window, the tray shows the notice once and the log
   records `Ctrl+Alt+Del not sent`. Restore the policy afterwards.
5. **Stop from the menu.** As an administrator user without elevation, use
   "Stop the server" in the tray: the UAC prompt appears. Decline it: the
   elevation error appears and the service keeps running. Accept it: the
   service stops.
6. **Fake tray.** With the tray running, open another copy by hand
   (`openvnc-host.exe --tray-agent`) and also a copy of the executable in
   another folder: both are rejected (`pipe client refused` in the log)
   and the real tray keeps working. With Process Explorer, as the same user,
   try to open the tray's memory: access denied.
7. **Logoff and logon with the same session number.** With user A logged on,
   log off and log on as user B at the console (the session usually comes back
   with the same number): `service.log` shows the tray relaunched, B's tray
   connects and the pipe has B's DACL (`accesschk \pipe\OpenVNC.Tray.<n>` or
   PowerShell `Get-Acl`). A's tray does not survive.
8. **Ticket reuse after restart.** Get a ticket from the central server,
   connect, restart the service and present the same ticket again within its
   validity: rejected as reuse.

## 8. Production checklist

- [ ] `require_tls = true` and a certificate from the internal CA (`tls_cert`, `tls_key`); clients with `--ca` or `--pin`
- [ ] `allowed_networks` with the internal networks (or `lan_only = true`)
- [ ] `auth_command` integrated with the directory, tested for rejection
- [ ] `ask_before_accept` according to the privacy policy
- [ ] `audit.log` collected by the SIEM, with alerts
- [ ] system firewall opening the ports only to the internal networks
- [ ] service running under an account without administrative privileges (on Windows OpenVNCServer is LocalSystem: restrict `state_dir` and use `admin_password_hash`)
- [ ] `require_central = true` if all access must go through the central server
- [ ] `files_send` / `files_receive` turned off if file transfer is not allowed
- [ ] prefer `password_hash` or `auth_command` over a local password used only by VNC Auth (see below)
- [ ] security battery (`tests/security/battery.py`) run against the binary going to production

### VNC Auth limit

Classic VNC Auth (DES, VeNCrypt subtype 261) uses only the **first 8
characters** of the password. This is a protocol limitation. With `require_tls`
it runs inside TLS, but password strength is limited to 8 characters. Clients
that send user and password (Plain, subtype 262, used by the OpenVNC clients)
have the full password checked against `password_hash`, pairing tokens or
`auth_command`.

## 9. Security tests

`tests/security/battery.py` starts temporary servers on `127.0.0.1` (ports 5981
to 5985) and checks, live: mandatory TLS with no clear-text types,
right/wrong/empty password, unknown user, malformed input, brute-force lockout,
audit log without the password, `allowed_networks`, `auth_command` (accept,
reject, control character, timeout failing closed) and refusal to start
`auth_command` without TLS.

```sh
python -I tests/security/battery.py path/to/openvnc-host [temp-dir]
```

The test password is random and is only passed through an environment variable.

`tests/security/sso_e2e.py` tests SSO end to end with a temporary Keycloak in
Podman: it generates a CA and certificates, creates the realm, the client with
device grant, groups and users with random passwords, approves the login the
way the browser would and checks: connection accepted, login denied at the
provider, restriction by `oidc_allowed_groups`, `oidc_auth`/`oidc_auth_failed`
auditing without token or password, and refusal to start OIDC without TLS. At
the end it deletes the container, the image and the generated files.

```sh
python -I tests/security/sso_e2e.py dir/with/openvnc-host-and-openvnc
```

Requires `podman` and `openssl` on the PATH and port 8443 free.
