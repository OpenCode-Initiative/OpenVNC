# Enterprise services manual

This manual covers deploying OpenVNC in a company: the on-premises central
server, SSO with an OpenID Connect provider, strict central mode, the Windows
service, network restrictions, file transfer policy, auditing and the
production checklist. For Active Directory, see the
[Active Directory manual](manual-active-directory.md). The full reference is
in [central.md](central.md) and [enterprise.md](enterprise.md).

OpenVNC needs no cloud service: there is no telemetry, no online account and
no relay. Servers only listen on their ports and never open outbound
connections (except to the central server or the SSO provider, when you
configure them).

## Contents

1. [Architecture](#1-architecture)
2. [Hardening each machine](#2-hardening-each-machine)
3. [Central server](#3-central-server)
4. [SSO with OpenID Connect](#4-sso-with-openid-connect)
5. [Strict central mode](#5-strict-central-mode)
6. [Windows service](#6-windows-service)
7. [Auditing and SIEM](#7-auditing-and-siem)
8. [File transfer policy](#8-file-transfer-policy)
9. [Other authentication options](#9-other-authentication-options)
10. [Production checklist](#10-production-checklist)

## 1. Architecture

```
            HTTPS 8443                         native protocol 5901 (QUIC or TCP, TLS 1.3)
 client ---------------> openvnc-server       client ------------------------------> machine (openvnc-host)
   1. sign in (AD, Kerberos,    |                 4. presents the ticket                 5. checks the signature (/jwks),
      local, device code)       |                                                           the machine id and the perms
   2. machine catalog           |
   3. short-lived ticket (JWT) <+                 machine ----- audit events -----> central (optional)
```

- The **central server** (OpenVNC CentralServer, packages
  `OpenVNC-CentralServer-<version>-<os>-<arch>.<ext>`) is the corporate gateway:
  it connects to Active Directory, holds users, groups, machines and grants, and issues
  tickets: ES256 JWTs valid for 120 s by default, bound to one machine and
  carrying its permissions.
- Each **machine** runs `openvnc-host` and trusts the central server as an
  OIDC issuer. It never stores user passwords.
- Without a central server, each machine can authenticate on its own with a
  password hash, paired devices, `auth_command` or an external OIDC provider.

## 2. Hardening each machine

Start from this base `openvnc.toml` (Windows: `%ProgramData%\OpenVNC`, Linux:
`/etc/openvnc`, macOS: `/Library/Application Support/OpenVNC`):

```toml
listen = "0.0.0.0:5900"
native_listen = "0.0.0.0:5901"
capture = "native"
view_only = false
max_clients = 2

# TLS with a certificate from the internal CA (without these, a self-signed one is generated)
require_tls = true
tls_cert = "C:\\ProgramData\\OpenVNC\\tls\\pc-01.crt"
tls_key = "C:\\ProgramData\\OpenVNC\\tls\\pc-01.key"

# networks
allowed_networks = ["10.0.0.0/8", "192.168.10.0/24"]   # or lan_only = true

# people
ask_before_accept = true         # the local user approves every session
idle_timeout_secs = 600          # 60 to 3600
admin_password_hash = "$argon2id$..."   # protects Settings and "Stop the server"

# state and audit
state_dir = "C:\\ProgramData\\OpenVNC\\state"
# audit_log = "C:\\ProgramData\\OpenVNC\\state\\audit.log"   # default: <state_dir>/audit.log
```

Notes:

- `require_tls = true` disables every clear-text security type. Classic VNC
  Auth inside TLS still checks only the first 8 characters of the password;
  OpenVNC clients send user and password, which are checked in full.
- `allowed_networks` rejects other addresses before any protocol exchange.
  Keep the system firewall restricted too: the two layers are independent.
- `ask_before_accept` fails closed: no answer within 30 s, or nobody at the
  machine, means no session (unless `allow_attended` says otherwise).
- Failed logins lock the IP out: after 5 failures, 30 s, doubling up to 15
  minutes.
- Generate hashes with `openvnc-host hash-password` (reads stdin). Never
  put a plaintext password in the file.
- For outside access, use the company VPN. Never expose the ports to the
  internet.

## 3. Central server

### 3.1 Install

```toml
# central.toml
listen = "0.0.0.0:8443"
issuer = "https://central.corp.local:8443"
state_dir = "central-state"
tls_names = ["central.corp.local"]
allowed_networks = ["10.0.0.0/8"]
# ticket_ttl = 120        # ticket lifetime, seconds
# session_ttl = 900       # sign in session, seconds
# lockout_free = 5        # failures before the progressive lockout
# max_connections = 256
# audit_log = "audit.log" # default: <state_dir>/audit.log
```

```sh
openvnc-server -c central.toml init
openvnc-server -c central.toml export-ca --out ca.pem
openvnc-server -c central.toml serve
```

`serve` runs in the foreground: run it under a service manager with a
dedicated account (examples in the
[Active Directory manual](manual-active-directory.md#35-running-the-central-server)).
Distribute `ca.pem` through a trusted channel.

### 3.2 Users, groups, machines and grants

Without `[ldap]`, the central server uses its own accounts (Argon2id). The
password comes from `OPENVNC_CENTRAL_PASSWORD` or a prompt, never from the
command line.

```sh
openvnc-server -c central.toml group add support
openvnc-server -c central.toml user add alice --group support
openvnc-server -c central.toml user add root --admin
openvnc-server -c central.toml group add-user support bob
openvnc-server -c central.toml user disable bob

openvnc-server -c central.toml machine add pc-01 --name "Finance 01" \
    --address 10.0.0.5 --port 5901 --fingerprint AA:BB:...
openvnc-server -c central.toml machine reset-secret pc-01

openvnc-server -c central.toml grant --group support --machine pc-01 --perms view,control,files
openvnc-server -c central.toml grant --user carol --machine pc-01 --perms view --ask true
openvnc-server -c central.toml revoke --user carol --machine pc-01
openvnc-server -c central.toml grants
openvnc-server -c central.toml audit --limit 100
```

| Permission | Allows |
|---|---|
| `view` | opening the session (required) |
| `control` | keyboard and mouse |
| `files` | file transfer and the file explorer |
| `clipboard` | reserved (not enforced yet) |

`--ask true|false` overrides the machine's `ask_before_accept` for that grant.

### 3.3 Machine side

```toml
require_tls = true
native_listen = "0.0.0.0:5901"
oidc_issuer = "https://central.corp.local:8443"
oidc_client_id = "openvnc"
oidc_ca = "C:\\ProgramData\\OpenVNC\\central-ca.pem"
central_machine_id = "pc-01"
central_url = "https://central.corp.local:8443"    # optional: forwards audit events
central_secret_env = "OPENVNC_CENTRAL_SECRET"       # or central_secret = "..."
```

The machine checks the ticket signature against the central server's
`/jwks`, the issuer, the audience, the expiry, the machine id and the
permissions, and refuses a ticket used twice (the used ids are kept in
`<state_dir>/oidc-replay`, so a restart does not allow reuse).

### 3.4 Signing in

- **Desktop**: choose **Company sign-in**, type the address and the CA
  if needed, sign in and pick a machine.
- **CLI**: `openvnc central-login https://central.corp.local:8443 --user alice --ca ca.pem`
  and then `openvnc native pc-01 --central https://central.corp.local:8443 --central-ca ca.pem`.
- **Device code**: devices without a browser can sign in through the
  `/device` page of the central server. The user types the code first and
  only then sees the target machine; never approve a code you did not start.

Failed sign ins trigger progressive lockouts by user and IP, by IP alone and
by user alone (short, so nobody can lock someone else out for long).

### 3.5 Limitations

- Administration is through the CLI only (no web page).
- Sign in sessions live in memory: restarting the central server signs
  everyone out.
- `clipboard` is not enforced yet.

## 4. SSO with OpenID Connect

Each machine can accept tokens straight from the company's identity provider
(Entra ID, Okta, Keycloak, Google Workspace, Authentik and others), without a
central server. The client uses the device code flow: it shows a URL and a
short code, the user signs in through the browser (with the provider's MFA
and conditional access) and the client receives the token.

### 4.1 Provider

Create a **public client** with the **device authorization grant**:

- Entra ID: in the app registration, enable "Allow public client flows" and
  configure the groups claim (or use app roles with
  `oidc_groups_claim = "roles"`).
- Okta: a "Native" app with the "Device Authorization" grant.
- Keycloak: enable "OAuth 2.0 Device Authorization Grant" on the client and
  add the "Group Membership" mapper (without the full path).

### 4.2 Machine

```toml
require_tls = true                                   # required
native_listen = "0.0.0.0:5901"                       # required
oidc_issuer = "https://login.corp.local/realms/it"   # https only
oidc_client_id = "openvnc"
oidc_scope = "openid profile email"                  # default
oidc_user_claim = "preferred_username"               # Entra: "upn" or "email"
oidc_groups_claim = "groups"                         # Entra: "groups" or "roles"
oidc_allowed_groups = ["support"]                    # empty = any user of the provider
# oidc_ca = "C:\\ProgramData\\OpenVNC\\internal-ca.pem"
```

The server checks the signature (RS256 or ES256) against the provider's JWKS,
`iss`, `aud`, `exp`, `nbf`, `iat`, the group and the user, and accepts each
token only once.

### 4.3 Client

```sh
openvnc native pc-01:5901 --sso
openvnc native pc-01:5901 --sso --sso-ca internal-ca.pem
```

In the desktop client: **Advanced options**, check **Sign in with your
company account (SSO)** (a TLS option is required) and, for an internal CA,
fill **SSO provider CA (optional)**.

SSO works on the native protocol only. Classic VNC viewers keep using a
password or `auth_command`. For SAML or providers without the device grant,
see the bridges in [enterprise.md](enterprise.md#bridges-for-saml-and-providers-without-device-grant).

## 5. Strict central mode

When every access must go through the central server:

```toml
require_tls = true
native_listen = "0.0.0.0:5901"
oidc_issuer = "https://central.corp.local:8443"
oidc_client_id = "openvnc"
central_machine_id = "pc-01"
require_central = true
```

- Only tickets issued for this machine are accepted. Passwords, paired
  devices, `auth_command`, password-less access and tokens from other issuers
  are refused, even if configured (they only produce a warning in the log).
- The RFB port closes every connection right after TCP: classic VNC viewers
  cannot connect.
- The server does not start if `oidc_issuer`, `oidc_client_id` or
  `central_machine_id` is missing, or if `allow_no_auth` or `allow_attended`
  is set.
- Each refusal is audited as `rejected` with reason `require_central`.

## 6. Windows service

The installer creates **OpenVNCServer** (LocalSystem, automatic start,
restart on failure). The service starts only after the **OpenVNC Config**
wizard has finished (`setup_done = true`).

How it is isolated:

- The service runs in session 0 and only supervises. A helper launched in the
  console session captures the screen, injects input and listens on the
  ports; it has no user interface.
- The tray icon runs with the token of the user signed in at the console and
  talks to the helper over a local named pipe, restricted to SYSTEM and that
  user, with checks on the executable and the parent process.
- The file explorer and file transfer impersonate the console user (NTFS
  permissions of that user, root in that user's profile) and are refused when
  nobody is signed in.
- The helper follows the sign in screen and UAC prompts. Ctrl+Alt+Del from the
  client works through `SendSAS`; the installer sets the
  `SoftwareSASGeneration = 1` policy for that.

Operation:

```powershell
sc.exe query OpenVNCServer
sc.exe stop OpenVNCServer
sc.exe start OpenVNCServer
```

- Logs: `C:\ProgramData\OpenVNC\logs\service.log` and `helper.log` (rotated at
  5 MB). Set `RUST_LOG=debug` in the service environment for more detail.
- To test by hand, stop the service and run
  `openvnc-host.exe --config C:\ProgramData\OpenVNC\openvnc.toml`.
- Because the helper runs as SYSTEM, keep `state_dir` in
  `C:\ProgramData\OpenVNC\state` (Administrators and SYSTEM only) and set
  `admin_password_hash`.

More details, including the manual test plan, in
[enterprise.md, section 7](enterprise.md#7-windows-service).

## 7. Auditing and SIEM

Every server writes one JSON document per line to `audit.log` in `state_dir`
(or to `audit_log`), with `ts` in Unix seconds (UTC):

```json
{"ts":1764115200,"event":"auth_failed","peer":"10.1.2.3:51234","reason":"wrong password"}
```

Main events: `server_start`, `connect`, `rejected` (`lan_only`, `max_clients`,
`lockout`, `require_central`), `tls`, `auth_ok`, `auth_failed`, `user_auth`,
`device_auth`, `oidc_auth`, `lockout`, `session`, `session_perms`,
`input_denied`, `file_received`, `file_offered`, `protocol_error`,
`disconnect`. The full table is in
[enterprise.md, section 5](enterprise.md#5-audit-log).

The central server writes its own log (`central_login`,
`central_user_precedence`, `central_net_denied`, plus the events forwarded by
machines with `central_url`).

Passwords, tokens and screen content are never logged.

Recommendations:

- Collect the files with your SIEM agent (Filebeat, Fluent Bit, NXLog, Wazuh
  agent) for Splunk, Elastic, Graylog, Wazuh or Sentinel. Each line is already
  a complete JSON document.
- Allow writes only to the service account, and rotate with `copytruncate`.
- Alert on `lockout`, bursts of `auth_failed`, and `rejected` with
  `lan_only` (someone outside the allowed networks trying).

## 8. File transfer policy

File transfer is off by default.

```toml
files_send = false          # machine to client
files_receive = false       # client to machine
# files_dir = "..."         # where received files go (default: the user's Downloads\OpenVNC)
# files_max_mb = 1024       # size limit per file
# files_access = "folders"  # explorer: "home" (default), "folders" or "all"
# files_roots = ["D:\\Shared", "E:\\Projects"]  # used by "folders"
```

With the central server, also grant or withhold the `files` permission per
group and machine. Transfers are audited (`file_received`, `file_offered`)
with name and size, never content.

## 9. Other authentication options

| Option | When to use |
|---|---|
| `password_hash` | small sites, one shared secret per machine (Argon2id) |
| Paired devices (`pairing = true`, `openvnc-host pair add`) | fixed support workstations, revocable tokens per device |
| `auth_command` | LDAP, AD, RADIUS with MFA, PAM/SSSD, Kerberos (password checked against the KDC), SSO portal codes |
| `oidc_*` | SSO straight with the identity provider (section 4) |
| Central server | one place for users, groups and permissions (section 3) |

`auth_command` runs a program you choose: user in `OPENVNC_USER`, client
address in `OPENVNC_PEER`, password on standard input, exit code 0 accepts,
anything else rejects (including a timeout). It requires `require_tls`.
Examples for each directory are in
[enterprise.md, section 2](enterprise.md#2-authentication-against-the-company-directory-auth_command).

## 10. Production checklist

- [ ] `require_tls = true` and a certificate from the internal CA; clients use `--ca` or `--pin`
- [ ] `allowed_networks` (or `lan_only`) on every machine and on the central server
- [ ] Firewall rules open only to the internal networks; no exposure to the internet
- [ ] Authentication through the central server, OIDC or `auth_command`, with rejection tested (wrong password, user outside the group, directory down)
- [ ] `require_central = true` if all access must go through the central server
- [ ] `ask_before_accept` and `idle_timeout_secs` according to the privacy policy
- [ ] `admin_password_hash` set and `state_dir` restricted to Administrators and SYSTEM
- [ ] `files_send` and `files_receive` off unless needed
- [ ] Audit logs from machines and the central server collected by the SIEM, with alerts
- [ ] Central server running as a dedicated account, its `state_dir` protected and backed up
- [ ] Security battery run against the binary going to production: `python -I tests/security/battery.py path/to/openvnc-host`
