# OpenVNC CentralServer (on-premises)

**OpenVNC CentralServer** (binary `openvnc-server`, packages
`OpenVNC-CentralServer-<version>-<os>-<arch>.<ext>`) is the corporate gateway:
it connects to Active Directory and centralizes access and permissions. It is
run by the company itself and holds users, groups, machines and permissions. It does not depend on the internet or the
cloud: it runs on a machine in the internal network, speaks only HTTPS and
has its own CA.

Flow:

1. The user signs in to the central server (username and password, or device code).
2. The central server lists the machines the user is allowed to access, with their permissions.
3. When a machine is chosen, the client requests a **ticket**: a short-lived
   ES256 JWT (default 120 s) with `iss`, `aud=openvnc`, `sub`,
   `preferred_username`, `groups`, `openvnc_machine`, `openvnc_perms`,
   `exp` and `jti`.
4. The client connects over the native protocol and sends the ticket as an OIDC token.
5. The machine's server verifies the signature using the central server's `/jwks`,
   checks that `openvnc_machine` is itself and applies the permissions.

## Web console

Open the server URL in a browser (by default `https://127.0.0.1:5899`) and sign
in with an administrator account. The browser warns about the certificate until
the CA from `openvnc-server export-ca` is trusted on that computer.

The console manages machines, users, groups, access grants, management grants
and central settings (page **Management**, see below) and clients,
disconnects or renews everyone, and shows the server settings and the last 200
log events. It is read-only for server settings: change those with
`openvnc-server setup` (see [deployment.md](deployment.md)) and restart the
service. Every change is written to the audit log with the administrator who made it.

## Installation

```toml
# central.toml
listen = "0.0.0.0:8443"
issuer = "https://central.corp.local:8443"   # URL that clients and servers use
state_dir = "central-state"                   # CA, ES256 key and store.json
# tls_names = ["central.corp.local", "10.0.0.2"]  # empty = issuer host
# client_id = "openvnc"      # aud of the tickets
# ticket_ttl = 120           # seconds
# session_ttl = 900          # login session, seconds
# audit_log = "audit.log"    # empty = state_dir/audit.log
# lockout_free = 5           # free failures before progressive lockout
# max_connections = 256
```

```sh
openvnc-server -c central.toml init                 # CA, keys and empty database
openvnc-server -c central.toml export-ca --out ca.pem
openvnc-server -c central.toml serve
```

Distribute `ca.pem` to clients and servers (or install it in the system store).
It is also available at `GET /ca.pem`, but only trust it through a secure
channel.

## Administration (CLI)

Passwords come from the `OPENVNC_CENTRAL_PASSWORD` variable or from a prompt,
never from the command line. Passwords are stored with Argon2id.

```sh
openvnc-server -c central.toml group add support
openvnc-server -c central.toml user add alice --group support
openvnc-server -c central.toml user add root --admin
openvnc-server -c central.toml user passwd|disable|enable|del alice
openvnc-server -c central.toml machine add pc-01 --name "Finance" \
    --address 10.0.0.5 --port 5901 --fingerprint AA:BB:...
#   prints the machine secret (last line): save it, it is not shown again
openvnc-server -c central.toml machine reset-secret pc-01
openvnc-server -c central.toml grant --group support --machine pc-01 --perms view,control,files
openvnc-server -c central.toml grant --user carol --machine pc-01 --perms view --ask true
openvnc-server -c central.toml revoke --user carol --machine pc-01
openvnc-server -c central.toml grants
openvnc-server -c central.toml manage-grant --group support --machine '*'
openvnc-server -c central.toml manage-grant --user maria@corp.local --machine pc-01
openvnc-server -c central.toml manage-revoke --user maria@corp.local --machine pc-01
openvnc-server -c central.toml manage-grants
openvnc-server -c central.toml policy set --machine '*' view_only true
openvnc-server -c central.toml policy set --machine pc-01 allowed_networks 10.0.0.0/8,192.168.0.0/16
openvnc-server -c central.toml policy unset --machine pc-01 allowed_networks
openvnc-server -c central.toml policy show [--machine pc-01]
openvnc-server -c central.toml policy keys
openvnc-server -c central.toml scan     # servers on the local network
openvnc-server -c central.toml client set alice --name "Alice" --document 123 \
  --id C-001 --mail alice@example.com --telephone "+1 555 0100"
openvnc-server -c central.toml client block|unblock|del alice
openvnc-server -c central.toml client list
openvnc-server -c central.toml disconnect-all
openvnc-server -c central.toml renew                          # right away
openvnc-server -c central.toml renew --message "Sign in again" --grace 60
openvnc-server -c central.toml audit --limit 100
openvnc-server -c central.toml sheet alice --machine pc-01 --out alice.html
```

Permissions: `view` (required to open the session), `control` (keyboard and
mouse), `files` (file transfer), `clipboard` (reserved).
`--ask true|false` overrides the local approval by whoever is at the machine.
`--fingerprint` is the output of `openvnc-host -c s.toml fingerprint`; the
client pins TLS to it.

## Managing machines from the central server

Two optional features, off by default on each machine (see
[ADR 0003](adr/0003-central-management-and-policy.md)).

**Who may manage a machine** (`central_manage = true` on the machine).
Opening OpenVNC Config and "Stop the server" in the tray ask for a sign-in to
the central server instead of the admin password: username and password, or
**Use my Windows account** (Kerberos). Only accounts in `manage-grant` for that
machine (or `*`) pass; AD groups work through the `[ldap]` group mapping. If the
machine also has an admin password, either one opens it: keep one as the
emergency route when the central server cannot be reached. Every attempt is
audited on the central server (`central_manage`, with the account, machine,
action and result). Managing gives no access to the screen, and access grants
do not let anyone manage.

**Settings imposed by the central server** (`central_policy = true` on the
machine). The machine asks for its settings at start and every minute, lays
them over its own file and keeps the last copy in
`<state_dir>/central-policy.json` for when the central server is down. A value
for `*` applies to every machine; a machine's own value wins. Only these keys
can be set (`policy keys`): `allow_attended`, `allowed_networks`,
`ask_before_accept`, `audio`, `discovery`, `files_access`, `files_max_mb`,
`files_receive`, `files_send`, `game_mode`, `idle_timeout_secs`, `lan_only`,
`log_keep_days`, `max_clients`, `max_fps`, `name`, `open_received_folder`,
`quality`, `require_central`, `require_tls`, `view_only`. Addresses, passwords,
programs and paths stay local. If the result is not a valid configuration, the
machine ignores the central settings and logs it. A change is audited on the
machine (`central_policy`); the Windows service applies it by restarting its
helper when no one is connected, other installations at the next restart.
OpenVNC Config shows which settings are managed by the central server.

## Connection sheet (QR code)

To give someone access (for example IT support), grant it and print a sheet:

```sh
openvnc-server -c central.toml sheet alice --machine pc-01 --out alice.html
```

Open the file in a browser and print it. It has two columns: on the left, the
data to type by hand (central server address, user, machine, CA download
address and fingerprint); on the right, only the QR code. `--machine` is
optional. For a local user the command requires an existing grant; an Active
Directory account is only checked at sign-in, and the command says so.

On the phone, with OpenVNC installed, scan the code with the camera and open
the link. The app shows the server, user, machine and CA fingerprint and asks
for confirmation. It then saves the sign-in profile (and the CA, used only by
that profile) and opens the sign-in form. The person types the password and
taps **Connect to** the machine. On a computer, paste the link in **Side menu**,
**Add from a connection link**.

The sheet and the link carry no password, ticket or secret: reading them gives
no access without the company password. They do reveal user, server and machine
names, so deliver them to the person, not to a public place. The address comes
from `issuer`, which must be reachable from the phone (including over VPN, if
needed). The command records `admin_sheet` in the audit log.

## Machine server configuration

```toml
oidc_issuer = "https://central.corp.local:8443"
oidc_client_id = "openvnc"
oidc_ca = "ca.pem"
central_machine_id = "pc-01"      # rejects tickets for other machines and applies perms
central_url = "https://central.corp.local:8443"   # optional: sends audit events
central_secret_env = "OPENVNC_CENTRAL_SECRET"      # or central_secret = "..."
# central_manage = true   # settings and "Stop" need a central sign-in (manage-grant)
# central_policy = true   # take the settings set with `openvnc-server policy`
```

With `central_machine_id`, a ticket without `openvnc_perms` is rejected. Without
`control`, input is ignored (event `input_denied`, once per
session); without `files`, transfers are rejected. The `session_perms` event
records the permissions of each session. With `central_url`, audit events
are sent in batches to `POST /api/audit` (best effort; the
secret never goes to the log).

## Clients

Desktop and Android: choose **Company sign-in**, enter the URL and CA
(optional). On a domain-joined machine with `[kerberos]` enabled on the central
server, the client shows "Signed in as CORP\jdoe" and **Sign in** uses the
session account (SSPI on Windows, Kerberos cache via GSSAPI on Linux), without
asking for a password. **Use another account** switches back to username and
password. Then click a machine in the list.

CLI:

```sh
# session account (Kerberos), no password
openvnc central-login https://central:8443 --ca ca.pem
# username and password
OPENVNC_CENTRAL_PASSWORD=... openvnc central-login https://central:8443 --user alice --ca ca.pem
openvnc native pc-01 --central https://central:8443 --central-ca ca.pem --user alice -o screen.png
```

Without `--user`, the CLI tries Kerberos with the session account; `--no-kerberos`
disables that attempt. With `--user` and without the variable, the password is
prompted for in the terminal (`--password-stdin` reads one line from standard input).

Kerberos on the client: only over `https://`, always with mutual authentication (the
login fails if the central server's response does not prove the service identity),
no NTLM and no credential delegation. On Linux, without a valid ticket
(empty `klist`), run `kinit` or log in to the domain; the
`libgssapi_krb5.so.2` library (package `libgssapi-krb5-2` or `krb5-libs`) must
be installed. The phone has no domain account: it keeps using username
and password.

## API

| Method | Path | Use |
|---|---|---|
| GET | `/.well-known/openid-configuration`, `/jwks` | OIDC discovery and ES256 key |
| GET | `/ca.pem`, `/health` | CA and health |
| POST | `/api/login` | `{"user","password"}` returns `session` |
| POST | `/api/login/negotiate` | Kerberos, `Authorization: Negotiate` (see below) |
| GET | `/api/machines` | catalog (Bearer session) |
| POST | `/api/ticket` | `{"machine"}` returns `ticket` (403 without a grant) |
| POST | `/api/audit` | ndjson, `Authorization: Machine <id> <secret>` |
| POST | `/api/manage` | `{"machine","action":"settings"\|"stop"}` (Bearer session) returns `{"allowed":true,"user","display"}` or 403 |
| GET | `/api/policy` | `{"settings":{...}}` for the machine, `Authorization: Machine <id> <secret>` |
| GET | `/api/audit?limit=N` | audit log, administrators only |
| POST | `/oauth/device`, `/oauth/token`; GET/POST `/device` | device code flow |

The discovery document lists the optional features in `openvnc_features`
(`manage`, `policy`); a central server without the field has neither.

Consecutive login failures trigger progressive lockout on three keys:

- user + IP: after `lockout_free` failures, 30 s doubling up to 15 min;
- IP only (stronger against sweeps across many users): after 3x `lockout_free` failures, up to 15 min; a successful login does not reset it;
- user only (global): after 4x `lockout_free` failures, at most 60 s, so that nobody can lock someone else's account for long.

On the `/device` page the user first enters the code; only then do they see the
target machine and the request's `client_id`, and they must check the confirmation
box before approving. Never approve a code you did not start.

## Active Directory and Kerberos

### Allowed networks

```toml
allowed_networks = ["10.0.0.0/8", "192.168.10.0/24", "fd00::/8"]
```

Connections from IPs outside the ranges are closed right at `accept`, before the
TLS handshake. Each rejection generates the `central_net_denied` event in the
audit log, rate limited (the excess events are counted in
`suppressed`). An empty list accepts any network.

### `[ldap]`: login with AD username and password

```toml
# local_users = true   # default: false when [ldap] is present (enable only for an emergency account)
# user_precedence = "ad"   # "ad" (default), "local" or "deny": same name in local and AD

[ldap]
url = "ldaps://dc01.corp.local:636"        # ldaps:// only (ldap:// and StartTLS are rejected)
domain = "corp.local"
netbios = "CORP"
base_dn = "DC=corp,DC=local"
ca_file = "internal-ca.pem"                 # optional; without it, system roots
bind_dn = "svc-openvnc@corp.local"          # service account, read only
bind_password_env = "OPENVNC_LDAP_PASSWORD" # the password lives in the variable, never in the file
group_cache_ttl = 300                       # seconds; 0 = always query AD
timeout = 5                                 # seconds per operation (1 to 20)
upn_suffixes = ["corp.com"]                 # optional; accepted alternative UPN suffixes

[[ldap.group_map]]
ad_group = "CN=Support L1,OU=Groups,DC=corp,DC=local"
group = "support"

[[ldap.group_map]]
ad_group = "CN=OpenVNC Admins,OU=Groups,DC=corp,DC=local"
group = "admins"
admin = true
```

- The user can type `maria`, `maria@corp.local` or `CORP\maria`.
  The canonical identity is `maria@corp.local` (lowercase) and the display
  name is `CORP\maria`.
- The password is checked by binding as the account itself. An empty password is
  rejected before any connection (in AD it would become an anonymous bind).
- Status and groups are read through the service account, including nested groups
  (`memberOf:1.2.840.113556.1.4.1941:`). The `group_map` DNs are
  compared case-insensitively. Anyone who does not fall into any mapped
  group is rejected (`no_group`).
- Accounts that are disabled, locked out, expired or required to change their
  password are rejected (`disabled`, `locked`, `expired`,
  `password_expired`).
- On every session use and every ticket issued the account is revalidated (with the
  `group_cache_ttl` cache). If AD is down, access is
  denied (HTTP 503) and the audit log records `ad_unavailable`.
- Grants accept `group:<central group>` and also
  `user:maria@corp.local`.
- Progressive lockouts also apply to AD (keyed by the canonical
  identity).
- The login audit records `user`, `display`, `ip`, `via`
  (`local`, `ldap` or `kerberos`), `flow` (`api` or `device`), `result` and
  `reason`. The password is never recorded.

#### Login by UPN

- The user can sign in with the UPN (`john.smith@corp.com`) even
  when it differs from the sAMAccountName (`jsmith`). The central server looks up
  the account through the service account with
  `(&(objectCategory=person)(objectClass=user)(userPrincipalName=...))`
  (value escaped per RFC 4515) and uses the sAMAccountName it finds.
  The canonical identity is still `jsmith@corp.local`.
- Accepted suffixes: the `domain` itself and those in `upn_suffixes` (without `@`,
  compared case-insensitively). A UPN with any other suffix is rejected.
- A UPN that does not exist in AD is rejected (`not_found`); a UPN shared by
  more than one account is rejected (`ambiguous_upn`).
- Without `bind_password_env` set (no service account), only the domain's own
  suffix works, using the part before the `@` as the
  sAMAccountName (old behavior). An alternative suffix requires the service
  account.
- The same applies to Kerberos: an enterprise principal
  (`john.smith\@corp.com@CORP.LOCAL`) is resolved by UPN.

#### Local user with the same name as an AD account (`user_precedence`)

With `local_users = true`, a name can exist on both sides. The
`user_precedence` key (at the top of the file, default `"ad"`) decides:

- `"ad"` (default): the central server queries AD. If the account exists in AD, the
  login goes to AD; the local user is only used when AD answers that
  the account does not exist. If AD is down, the login is denied
  (HTTP 503, `ad_unavailable`): it never falls back to local when in doubt.
- `"local"`: the local user wins without querying AD (old
  behavior). Use it only when the local account is intentionally a shadow.
- `"deny"`: if the name exists on both sides, the login is rejected (HTTP 401,
  reason `collision`). If AD answers that the account does not exist, the local
  account applies; AD being down also denies.

Each decision generates the `central_user_precedence` event in the audit log, with
`user`, `ip`, `flow`, `precedence`, `decision` and `reason`
(`exists_in_ad`, `absent_from_ad`, `collision`, `ad_unavailable` or
`explicit_local`). The password is never recorded.

Service account: create a regular user (for example `svc-openvnc`), with no
privileges beyond reading the directory, a long password and no interactive
expiration. Do not use an administrative account.

### `[kerberos]`: passwordless login (`POST /api/login/negotiate`)

```toml
[kerberos]
enabled = true
realm = "CORP.LOCAL"
spn = "HTTP/central.corp.local"
keytab = "/etc/openvnc/central.keytab"  # Linux only; on Windows the service account applies
```

Requires `[ldap]` (status and groups come from AD). The client sends
`Authorization: Negotiate <token>` with an empty body or `{}`. Responses:

- 200 with the same JSON as `/api/login` plus `display`, and
  `WWW-Authenticate: Negotiate <token>` when there is mutual authentication;
- 401 with `WWW-Authenticate: Negotiate` and `{"error"}` on failure; NTLM or a
  multi-step exchange gets "only Kerberos is accepted";
- 404 when Kerberos is not enabled.

`spn` is optional. Without it the central server accepts any service in the keytab (or
in the service account on Windows), as before. With it:

- the value must have the form `HTTP/<fqdn>` (the `@REALM` is optional and, if
  present, must be the `realm`); an invalid value prevents startup;
- on Linux the central server acquires an acceptor credential only for
  `HTTP/<fqdn>@REALM`: a ticket issued for another SPN in the keytab is rejected.
  If the credential cannot be obtained, the central server does not start;
- on Windows the central server checks the context's server name
  (`SECPKG_ATTR_NATIVE_NAMES`) against `spn`, case-insensitively and with optional
  `@REALM`. A mismatch is rejected; if Windows does not report the name, the
  login is denied (fail closed);
- the client must reach the central server by the same FQDN as the SPN (do not use an IP
  or a short name, otherwise the ticket is issued for another SPN and rejected).

Register the SPN on the service account that runs the central server:

```bat
setspn -S HTTP/central.corp.local CORP\svc-openvnc
```

On Linux, generate the keytab in AD with `ktpass` (or on Linux itself with
`msktutil`) and restrict its permissions:

```sh
ktpass -princ HTTP/central.corp.local@CORP.LOCAL -mapuser CORP\svc-openvnc \
  -crypto AES256-SHA1 -ptype KRB5_NT_PRINCIPAL -pass * -out central.keytab
# or: msktutil --create --service HTTP/central.corp.local --keytab /etc/openvnc/central.keytab --enctypes 0x18
chown openvnc:openvnc /etc/openvnc/central.keytab && chmod 600 /etc/openvnc/central.keytab
```

Precautions:

- **Clock**: Kerberos rejects tickets with a skew greater than 5 minutes.
  Sync the central server with the domain's NTP.
- **Encryption**: enable AES only (check "This account supports Kerberos
  AES 256 bit encryption" on the service account) and disable RC4 via GPO.
- **Replay**: the Kerberos library (SSPI or MIT krb5) keeps the replay
  cache; in addition the token is only valid inside TLS.
- The header accepts a token of up to 64 KiB in valid base64.

## Limitations

- No web administration page (CLI only).
- Connection link: the app only reads it when it starts. If OpenVNC is already
  open, close it and scan again. Some camera apps do not open `openvnc://`
  links; use another QR code reader.
- Typing the sheet by hand on a phone does not work with the central server's
  private CA, because the app needs the certificate file: use the QR code.
- The machine server stores used `jti` values on disk
  (`<state_dir>/oidc-replay`, with expiry and cleanup): restarting does not allow
  reuse. If the file cannot be read or written, the ticket is rejected.
- The GSSAPI path (central server on Linux with a keytab) has not been tested on a real
  domain in this version; SSPI (central server on Windows) is the main path.
- `clipboard` is not enforced yet (there is no clipboard channel).
- Login sessions are kept in memory: restarting the central server ends all of them.

## Manual tests on a real domain

They need a test AD domain (they do not run in CI). Watch the central server's
audit log (events `central_login`, `central_user_precedence`).

1. **UPN different from `sAMAccountName`.** Create a user with
   `sAMAccountName = jdoe` and UPN `john.doe@corp.com` (suffix in
   `upn_suffixes`). Sign in by password with the UPN and through the Windows session
   (Kerberos): both resolve to `jdoe` via LDAP and receive the
   permissions of that user's groups. A UPN with a suffix outside the list is rejected.
2. **SPN.** With `spn = "HTTP/central.corp.local"`, connect using the right
   name: accepted. Register a second SPN on the same account
   (`setspn -S HTTP/other.corp.local ...`) and connect using the other name: the
   central server rejects it (ticket SPN differs from the configured one). An `spn` that
   is not `HTTP/<host>` makes the central server reject the configuration at startup.
3. **Local vs AD precedence.** Create a local user `ana` and an `ana`
   account in AD, with `local_users = true`:
   - `user_precedence = "ad"` (default): the AD password works, the local one does not;
   - `"local"`: the local password works; the event records the choice;
   - `"deny"`: the login is rejected ("collision"), counts toward the brute force
     lockout and generates an event.
   With AD down, the login for `ana` is rejected with 503 (it never falls back to
   the local account because AD is missing).
4. **Account disabled midway.** Disable the account in AD and request another
   ticket: rejected.

## End-to-end test

```sh
python -I tests/security/central_e2e.py <dir with openvnc-server, openvnc-host and openvnc>
```
