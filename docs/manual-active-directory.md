# Active Directory manual

This manual shows, step by step, how to make OpenVNC authenticate with
Active Directory (AD) accounts and how to control, from AD, who can access
which machine. The complete reference for each key is in
[central.md](central.md) and [enterprise.md](enterprise.md).

## Contents

1. [Choosing an approach](#1-choosing-an-approach)
2. [Prerequisites](#2-prerequisites)
3. [Approach A: central server with AD](#3-approach-a-central-server-with-ad)
4. [Kerberos: passwordless sign in](#4-kerberos-passwordless-sign-in)
5. [Configuring the machines](#5-configuring-the-machines)
6. [Signing in from the clients](#6-signing-in-from-the-clients)
7. [Approach B: AD directly on each machine (`auth_command`)](#7-approach-b-ad-directly-on-each-machine-auth_command)
8. [Rollout with GPO](#8-rollout-with-gpo)
9. [Auditing](#9-auditing)
10. [Troubleshooting](#10-troubleshooting)
11. [Checklist](#11-checklist)

## 1. Choosing an approach

| | A: central server (recommended) | B: `auth_command` on each machine |
|---|---|---|
| Where AD is queried | only on the central server (LDAPS) | on every machine, by a script |
| Passwordless sign in (Kerberos) | yes, with the Windows or Linux domain session | no (user and password, checked against the KDC) |
| Per-machine permissions | grants by AD group: `view`, `control`, `files` | one AD group per machine, checked by the script |
| Catalog of machines in the client | yes | no (the user types the address) |
| Classic VNC viewers | no (native protocol only) | yes, through VeNCrypt with user and password |
| Extra infrastructure | one central server | none |

Use **A** when you want a single place to manage access, Kerberos SSO and a
machine list in the client. Use **B** for small sites, or when classic VNC
viewers must also sign in with AD accounts.

## 2. Prerequisites

For both approaches:

- OpenVNC installed on the machines that will be accessed (see the
  [README](../README.md#installation)).
- TLS on every machine: `require_tls = true`. AD passwords only ever travel
  inside TLS; the server refuses to start `auth_command` without it.
- Synchronized clocks (domain NTP). Kerberos rejects a skew above 5 minutes and
  tickets have short lifetimes.

For approach A, additionally:

- A machine for the central server (Windows Server or Linux), reachable by the
  clients and the machines on TCP 8443 (or the port you choose), with a DNS
  name, for example `central.corp.local`.
- A domain controller reachable over **LDAPS (port 636)** from the central
  server, with a certificate the central server trusts (system store or
  `ca_file`). Plain `ldap://` and StartTLS are rejected.
- A **service account** in AD, for example `svc-openvnc`: a regular user with
  read access to the directory only, a long password, no interactive sign in
  and no administrative rights.
- AD groups for the people who will use OpenVNC, for example
  `CN=Support L1,OU=Groups,DC=corp,DC=local` and
  `CN=OpenVNC Admins,OU=Groups,DC=corp,DC=local`.

## 3. Approach A: central server with AD

### 3.1 Install and initialize the central server

Copy `openvnc-central` to the server (for example `C:\OpenVNC\Central` or
`/opt/openvnc`) and create `central.toml` next to it:

```toml
listen = "0.0.0.0:8443"
issuer = "https://central.corp.local:8443"   # the URL clients and machines use
state_dir = "central-state"                   # CA, signing key and database
tls_names = ["central.corp.local"]            # names in the TLS certificate
allowed_networks = ["10.0.0.0/8"]             # only the internal networks
# user_precedence = "ad"                      # see 3.4
# local_users = true                          # only for an emergency account, see 3.4

[ldap]
url = "ldaps://dc01.corp.local:636"
domain = "corp.local"
netbios = "CORP"
base_dn = "DC=corp,DC=local"
ca_file = "internal-ca.pem"                   # optional; without it, the system roots
bind_dn = "svc-openvnc@corp.local"
bind_password_env = "OPENVNC_LDAP_PASSWORD"   # the password lives in the variable, never in the file
group_cache_ttl = 300                         # seconds; 0 = always query AD
timeout = 5                                   # seconds per LDAP operation (1 to 20)
# upn_suffixes = ["corp.com"]                 # alternative UPN suffixes, see 3.3

[[ldap.group_map]]
ad_group = "CN=Support L1,OU=Groups,DC=corp,DC=local"
group = "support"

[[ldap.group_map]]
ad_group = "CN=OpenVNC Admins,OU=Groups,DC=corp,DC=local"
group = "admins"
admin = true
```

Initialize it and export its CA:

```sh
openvnc-central -c central.toml init
openvnc-central -c central.toml export-ca --out ca.pem
```

`init` creates the internal CA, the ticket signing key (ES256) and an empty
database in `state_dir`. Protect that folder: only the account that runs the
central server should read it.

Distribute `ca.pem` to the clients and to the machines through a trusted
channel (GPO, software distribution, or the system certificate store). It is
also served at `GET /ca.pem`, but do not trust a copy downloaded over the
network without checking it.

### 3.2 How AD groups become permissions

Each `[[ldap.group_map]]` maps one AD group (by DN, case-insensitive, nested
groups included) to a group on the central server. `admin = true` makes its
members central server administrators (they can read the audit log through
the API). A user who is in no mapped group cannot sign in (reason `no_group`).

Permissions are granted to central groups (or to individual AD users) per
machine:

```sh
openvnc-central -c central.toml group add support
openvnc-central -c central.toml group add admins

openvnc-central -c central.toml machine add pc-01 --name "Finance 01" \
    --address 10.0.0.5 --port 5901 --fingerprint AA:BB:...
#   the last line printed is the machine secret: save it, it is not shown again

openvnc-central -c central.toml grant --group support --machine pc-01 --perms view,control
openvnc-central -c central.toml grant --group admins  --machine pc-01 --perms view,control,files
openvnc-central -c central.toml grant --user maria@corp.local --machine pc-01 --perms view --ask true
openvnc-central -c central.toml grants
```

- `view` is required to open a session, `control` allows keyboard and mouse,
  `files` allows file transfer.
- `--ask true` forces the person at the machine to approve each session from
  that grant; `--ask false` skips the approval.
- `--fingerprint` is the output of `openvnc-server fingerprint` on the
  machine; clients pin TLS to it.

From now on, access is managed in AD: adding someone to `Support L1` gives
them the support permissions, and removing or disabling the account takes
them away. The account is revalidated on every ticket (with the
`group_cache_ttl` cache), so a disabled account stops working within at most
`group_cache_ttl` seconds.

### 3.3 User names and UPN

The user can type `maria`, `maria@corp.local` or `CORP\maria`. The canonical
identity is `maria@corp.local` (lowercase) and the display name is
`CORP\maria`.

When the UPN differs from the sAMAccountName (UPN `john.smith@corp.com`,
account `jsmith`), the central server looks up the account by UPN through the
service account and uses the sAMAccountName it finds. Accepted UPN suffixes
are the `domain` itself plus those in `upn_suffixes`. A UPN that does not
exist is rejected (`not_found`); a UPN shared by two accounts is rejected
(`ambiguous_upn`).

Accounts that are disabled, locked out, expired or must change their password
are rejected (`disabled`, `locked`, `expired`, `password_expired`).

### 3.4 Local accounts and precedence

With `[ldap]` present, local central accounts are off by default. If you need
an emergency administrator that works with AD down, set `local_users = true`
and create it with a name that does not exist in AD:

```sh
openvnc-central -c central.toml user add breakglass --admin
```

`user_precedence` decides what happens when a name exists both locally and in
AD: `"ad"` (default, AD wins and AD being down denies), `"local"` (the local
account wins without asking AD) or `"deny"` (a collision is rejected). With
AD down, a login that depends on AD is always denied (HTTP 503,
`ad_unavailable`); it never falls back to a local account when in doubt.

### 3.5 Running the central server

`openvnc-central serve` runs in the foreground; it has no built-in service
mode. Run it under your service manager, with the service account and with
`OPENVNC_LDAP_PASSWORD` set only in that service's environment.

- **Windows**: use a scheduled task "At startup", running as `CORP\svc-openvnc`
  (whether the user is logged on or not), or a service wrapper of your choice,
  with the action
  `C:\OpenVNC\Central\openvnc-central.exe -c C:\OpenVNC\Central\central.toml serve`.
  Running it as `svc-openvnc` is also what makes Kerberos work (section 4).
- **Linux**: for example, a systemd unit (adjust paths and user; this is only
  an example, not a file shipped with OpenVNC):

  ```ini
  [Unit]
  Description=OpenVNC central server
  After=network-online.target

  [Service]
  User=openvnc
  WorkingDirectory=/opt/openvnc
  EnvironmentFile=/etc/openvnc/central.env   # OPENVNC_LDAP_PASSWORD=..., mode 0600
  ExecStart=/opt/openvnc/openvnc-central -c /etc/openvnc/central.toml serve
  Restart=on-failure

  [Install]
  WantedBy=multi-user.target
  ```

Open the port in the firewall only for the internal networks and check
`GET https://central.corp.local:8443/health`.

## 4. Kerberos: passwordless sign in

With Kerberos, a user signed in to a domain computer opens the client and is
signed in to the central server with their session ("Signed in as
CORP\maria"), without typing a password. It requires `[ldap]`, because status
and groups still come from AD.

### 4.1 Register the SPN

The client asks for a ticket for `HTTP/<central server FQDN>`. Register that
SPN on the account that runs the central server:

```bat
setspn -S HTTP/central.corp.local CORP\svc-openvnc
```

On the service account, check **This account supports Kerberos AES 256 bit
encryption**, and disable RC4 in the domain through GPO.

### 4.2 Configure the central server

```toml
[kerberos]
enabled = true
realm = "CORP.LOCAL"
spn = "HTTP/central.corp.local"
# keytab = "/etc/openvnc/central.keytab"   # Linux only
```

- **Windows**: no keytab. The central server uses the credentials of the
  account it runs as (SSPI), which is why it must run as `svc-openvnc`.
- **Linux**: create a keytab for the SPN and restrict it to the service user:

  ```sh
  # on a domain controller
  ktpass -princ HTTP/central.corp.local@CORP.LOCAL -mapuser CORP\svc-openvnc \
    -crypto AES256-SHA1 -ptype KRB5_NT_PRINCIPAL -pass * -out central.keytab
  # or, on Linux: msktutil --create --service HTTP/central.corp.local \
  #   --keytab /etc/openvnc/central.keytab --enctypes 0x18
  chown openvnc:openvnc /etc/openvnc/central.keytab
  chmod 600 /etc/openvnc/central.keytab
  ```

With `spn` set, a ticket for any other SPN is rejected, and an `spn` that is
not `HTTP/<fqdn>` stops the central server at startup. Only Kerberos is
accepted: NTLM is refused, and there is no credential delegation.

### 4.3 Requirements on the clients

- Reach the central server by the **same FQDN** as the SPN
  (`https://central.corp.local:8443`). An IP address or a short name makes the
  ticket be issued for another SPN, and it is rejected.
- Windows: the computer is domain-joined and the user signed in with a domain
  account.
- Linux: a valid ticket (`klist`; if empty, run `kinit` or sign in to the
  domain) and the `libgssapi_krb5.so.2` library (package `libgssapi-krb5-2` or
  `krb5-libs`).
- Android has no domain session and keeps using user and password.

## 5. Configuring the machines

On each machine to be accessed, register it on the central server (3.2) and
add to its `openvnc.toml`:

```toml
require_tls = true
native_listen = "0.0.0.0:5901"
capture = "native"
view_only = false

oidc_issuer = "https://central.corp.local:8443"
oidc_client_id = "openvnc"
oidc_ca = "C:\\ProgramData\\OpenVNC\\central-ca.pem"   # the ca.pem exported in 3.1
central_machine_id = "pc-01"                            # the id used in "machine add"
central_url = "https://central.corp.local:8443"        # optional: sends audit events
central_secret_env = "OPENVNC_CENTRAL_SECRET"           # the machine secret from "machine add"

require_central = true   # recommended: accept only central server tickets
```

- With `central_machine_id`, a ticket for another machine, or without
  permissions, is rejected. Without `control`, keyboard and mouse are ignored;
  without `files`, transfers are refused.
- With `require_central = true`, passwords, paired devices, `auth_command`
  and the RFB port are all refused: the only way in is a ticket from the
  central server. See the [enterprise manual](manual-enterprise.md#5-strict-central-mode).
- `central_secret_env` names an environment variable. On Windows, the service
  runs as LocalSystem, so set it as a system environment variable restricted
  by policy, or use `central_secret` in the file and keep the file readable
  only by Administrators and SYSTEM.

Restart the server (`sc.exe stop OpenVNCServer` and `sc.exe start
OpenVNCServer` on Windows).

## 6. Signing in from the clients

**Desktop client.** Check **Company central server**, type the central server
address (`https://central.corp.local:8443`) and, if `ca.pem` is not in the
system store, select it in **Central server CA (PEM, optional)**. On a domain
computer with Kerberos the client shows "Signed in as CORP\maria" and
**Sign in** needs no password; **Use another account** switches to user and
password. Then pick a machine from the list.

**Command line:**

```sh
# session account (Kerberos), no password
openvnc central-login https://central.corp.local:8443 --ca ca.pem

# user and password (the password comes from the variable, a prompt or --password-stdin)
openvnc central-login https://central.corp.local:8443 --user maria --ca ca.pem --no-kerberos

# connect to a machine through the central server
openvnc native pc-01 --central https://central.corp.local:8443 --central-ca ca.pem -o screen.png
```

Without `--user`, the CLI tries Kerberos with the session account;
`--no-kerberos` disables that attempt.

## 7. Approach B: AD directly on each machine (`auth_command`)

Each server runs a program to validate the user and password it receives. On
Windows, a PowerShell script validates against the domain (which uses the
domain's Kerberos underneath) and checks group membership.

### 7.1 Script

Save as `C:\ProgramData\OpenVNC\auth-ad.ps1`, writable only by Administrators:

```powershell
# Accepts members of VNC-<COMPUTER-NAME> or VNC-All
$pw = [Console]::In.ReadToEnd()
Add-Type -AssemblyName System.DirectoryServices.AccountManagement
$ctx = New-Object System.DirectoryServices.AccountManagement.PrincipalContext('Domain', 'corp.local')
if (-not $ctx.ValidateCredentials($env:OPENVNC_USER, $pw)) { exit 1 }
$u = [System.DirectoryServices.AccountManagement.UserPrincipal]::FindByIdentity($ctx, $env:OPENVNC_USER)
if ($null -eq $u) { exit 1 }
foreach ($g in @("VNC-$env:COMPUTERNAME", 'VNC-All')) {
  if ($u.IsMemberOf($ctx, 'SamAccountName', $g)) { exit 0 }
}
exit 1
```

Create the groups `VNC-All` (access to every machine) and `VNC-<NAME>` for
each machine (for example `VNC-PC-01`). Access is then granted and revoked
only in AD.

### 7.2 Server configuration

```toml
require_tls = true                 # required with auth_command
native_listen = "0.0.0.0:5901"
capture = "native"
view_only = false
auth_command = ["powershell", "-NoProfile", "-NonInteractive", "-File", "C:\\ProgramData\\OpenVNC\\auth-ad.ps1"]
auth_timeout_secs = 10
ask_before_accept = true           # optional: the local user approves, and sees who is asking
```

Contract of the program: the user comes in `OPENVNC_USER`, the client address
in `OPENVNC_PEER`, the password on standard input. Exit code 0 accepts;
anything else, a crash or a timeout rejects. The password never appears on a
command line or in a log.

On Linux and macOS, use the LDAP (`ldapwhoami` over LDAPS or `-ZZ`), Kerberos
(`kinit`) or PAM/SSSD examples in
[enterprise.md](enterprise.md#2-authentication-against-the-company-directory-auth_command).

### 7.3 Signing in

- Desktop client: type the AD user name and password on the connection
  screen.
- CLI: `openvnc native pc-01:5901 --user maria --password-stdin -o s.png`
  (the native protocol always uses TLS).
- Classic VNC viewers with VeNCrypt (X509Plain) send the user and password
  too.

## 8. Rollout with GPO

1. Deploy `OpenVNC-Setup-X.exe` with your software distribution tool (it
   needs administrator rights; the installer creates the service, the firewall
   rules and the base configuration).
2. Copy the same `openvnc.toml` to `C:\ProgramData\OpenVNC\` with a GPO
   (Computer Configuration, Preferences, Files), and, for approach B, also
   `auth-ad.ps1`. For approach A, `central_machine_id` differs per machine: use
   one file per machine, or generate it at startup from `%COMPUTERNAME%`.
3. Deploy `ca.pem` (central server CA and, if used, the CA of `tls_cert`) to
   **Trusted Root Certification Authorities** or to a file referenced by
   `oidc_ca`.
4. Restrict the firewall rules "OpenVNC Server" (TCP) and
   "OpenVNC Server (QUIC)" (UDP) to the internal networks.
5. Restart the service with a startup script, or wait for the next reboot.

## 9. Auditing

- Central server: `central_login` (with `user`, `display`, `ip`, `via` =
  `local`, `ldap` or `kerberos`, `result`, `reason`), `central_user_precedence`
  and `central_net_denied`. Read them with
  `openvnc-central -c central.toml audit --limit 100`.
- Machines: `oidc_auth` and `session_perms` (approach A), `user_auth` and
  `user_auth_failed` (approach B), `rejected` with reason `require_central`.

Passwords and tokens are never logged. Ship the files to the SIEM as described
in the [enterprise manual](manual-enterprise.md#7-auditing-and-siem).

## 10. Troubleshooting

| Symptom | Likely cause |
|---|---|
| Login denied with `no_group` | the user is in no AD group listed in `[[ldap.group_map]]` (check the DN) |
| HTTP 503, `ad_unavailable` | the central server cannot reach the DC over LDAPS, the DC certificate is not trusted, or `timeout` is too low |
| The central server does not start | invalid `spn`, Kerberos acceptor credential not available (keytab, permissions), `ldap://` URL, or missing `OPENVNC_LDAP_PASSWORD` |
| Kerberos falls back to the password | the client uses an IP or short name instead of the FQDN, SPN not registered or duplicated (`setspn -Q HTTP/central.corp.local`), clock skew, or no ticket (`klist`) |
| "only Kerberos is accepted" | the client offered NTLM: the SPN is missing or the client is not in the domain |
| A disabled account still works for a while | expected up to `group_cache_ttl` seconds; lower it if needed |
| UPN rejected | its suffix is not the `domain` and is not in `upn_suffixes`, or there is no service account |
| The machine rejects the ticket | `central_machine_id` differs from the id on the central server, `oidc_issuer` differs from `issuer`, or the clock is off |
| `auth_command` always rejects | script path, PowerShell execution policy, the server account cannot reach the DC, or the user is not in `VNC-<NAME>`/`VNC-All`; see `helper.log` |

## 11. Checklist

- [ ] LDAPS only, with a trusted DC certificate
- [ ] Read-only service account, password only in `OPENVNC_LDAP_PASSWORD`
- [ ] `[[ldap.group_map]]` with dedicated AD groups; administrators in a separate group
- [ ] SPN registered once, AES only, RC4 disabled, clocks in sync
- [ ] `ca.pem` distributed through a trusted channel
- [ ] Machines with `require_tls`, `central_machine_id` and `require_central = true`
- [ ] `allowed_networks` on the central server and on the machines; firewall restricted to internal networks
- [ ] Emergency local account (if any) with a name that does not exist in AD
- [ ] Audit logs from the central server and the machines collected by the SIEM
- [ ] Manual tests on a test domain (see [central.md](central.md#manual-tests-on-a-real-domain))
