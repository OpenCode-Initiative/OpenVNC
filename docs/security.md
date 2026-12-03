# Security: controls

| Control | Requirement |
|---|---|
| Invalid messages | Reject with `Error::Protocol` |
| Huge payload | Configurable, mandatory limits |
| Decompression | Output limit |
| Integers | `checked_*` in size arithmetic |
| TLS | Validate chain and identity; explicit TOFU |
| Authentication | Never log passwords |
| Reconnection | Attempt limit and backoff |
| Dependencies | `cargo audit`, `cargo deny` |
| Downgrade | When TLS is requested (`--tls/--pin/--tofu/--ca`), the client rejects servers without VeNCrypt; `require_tls` on the server offers only VeNCrypt |
| Pinning/TOFU | `--pin` pins the certificate's SHA-256; `--tofu-accept` writes it to known_hosts and then requires the same certificate |
| Pairing | 256-bit token shown once; the server stores only the SHA-256; it only travels inside TLS (X509Plain) |
| Revocation | `pair revoke <id>` takes effect on the next connection |
| Auditing | JSON lines in `<state_dir>/audit.log`: connection, TLS, auth (with the failure reason), rejection, disconnection; never tokens or passwords |
| Brute force | 5 consecutive failures per IP block it for 30 s, doubling up to 15 min; rejected right at accept (`rejected`/`lockout`); success resets it; table limited to 10 thousand IPs |
| Network restriction | `allowed_networks` (CIDR, IPv4/IPv6) or `lan_only`; checked before any protocol byte |
| External authentication | `auth_command` (LDAP/AD, RADIUS, PAM, SSO bridge): password only through stdin, timeout, fail closed, requires `require_tls` |
| Local approval | `ask_before_accept` asks whoever is at the machine for confirmation |
| File transfer | `files_send`/`files_receive` can be turned off, `files_max_mb` limit, fixed directory, audited |
| File explorer | Absolute paths, no `..`, NUL, control characters, UNC or device prefix; canonicalized and confined to `files_root` (when set); symbolic links never followed on write and delete; listing and downloading require `files_send`, creating, renaming, uploading and deleting require `files_receive`; every operation audited (`fs_list`, `fs_download`, `fs_upload`, `fs_mkdir`, `fs_rename`, `fs_delete`) |
| Local input lock | Only with control permission (session without `view_only`); low-level hooks that drop only physical events; released at the end of the session, when the connection drops, after 10 s without traffic and by a `Drop` guard; audited (`input_lock`/`input_unlock`) |
| Secrets at rest | local password stored as a hash (`password_hash`) or protected by DPAPI on Windows (`password_protected`); pairing tokens only as SHA-256. Client: saved connection and directory (AD) passwords are stored only on request, with DPAPI on Windows, AES-GCM under an Android Keystore key on Android, and in a 0600 file without encryption elsewhere; they are never exported or sent to the central server's catalog |
| Central server and AD | AD login only over LDAPS with a verified certificate (configurable internal CA); empty password rejected before the bind; filters and DNs escaped (RFC 4515 and 4514); nested groups (`1.2.840.113556.1.4.1941`); disabled, locked out or expired accounts, or accounts with a mandatory password change, rejected; status and groups revalidated on every ticket (short cache); AD down answers 503 (fail closed); `allowed_networks` on the central server rejects before TLS |
| Kerberos | `POST /api/login/negotiate` only accepts Kerberos (NTLM and multi-step exchanges rejected), header up to 64 KiB, user name taken from the security context; the client only sends the token over `https://`, requires mutual authentication and does not delegate the credential |
| Connection link (QR code) | Only public data (`https://` server, user, machine, CA); never a password, ticket or secret. Read as untrusted input (size limits, no user info in the URL, no control or text-reordering characters); nothing is saved without confirmation, which shows the server and CA fingerprint; no automatic sign-in; the CA is used only by that profile and existing profiles are never overwritten. Anyone can craft such a link to imitate a sign-in, so accept only those from the company's IT team |
| Central only | `require_central` on the host: only the central ticket (local password, pairing, `auth_command` and direct OIDC rejected); RFB without a ticket is closed and audited |
| Windows service | Service as LocalSystem; the capture and input helper runs as SYSTEM in the console session without any window; the tray runs with the signed-in user's token and talks to the helper through a local pipe with a restricted DACL; without a tray, `ask_before_accept` denies |

## Access: who can get in and how

1. **Network:** the IP goes through `allowed_networks`/`lan_only` and the brute force lockout.
2. **Limit:** at most `max_clients` simultaneous sessions.
3. **TLS:** with `require_tls`, only VeNCrypt (RFB) or TLS/QUIC (native); no downgrade.
4. **Credential** (one of):
   - the server's local password (user `openvnc`);
   - paired device token (`pair add`, revocable with `pair revoke`);
   - company user and password through `auth_command`;
   - OIDC SSO (`id_token` via device code, only in the native protocol, requires TLS);
   - central server ticket (ES256, 120 s, bound to the machine, with `jti`), obtained with the AD user and password or with the session account (Kerberos). With `require_central`, only this one.
5. **Approval:** `ask_before_accept` (when enabled).
6. **Session permissions:** `view_only`, `files_send`, `files_receive`.

With no credential configured, the server only agrees to listen on loopback (`allow_no_auth`).

## File explorer

In the desktop client, the **Explorer** button opens two panes: this computer on the left and the remote computer on the right. Each pane has a path bar, up one level, refresh, a drive list and sorting by name, size or date. Drag items from one pane to the other, or use **Upload**/**Download**; folders go whole (recursive). The queue shows progress and allows canceling; the partial file is deleted. If the destination already exists, the client asks for confirmation before replacing it. **New folder**, **Rename** and **Delete** (with confirmation) work on both sides. On the phone one pane appears at a time, with a "This device"/"Remote" selector.

On the server:

- `files_send = false` turns off listing and downloading; `files_receive = false` turns off creating, renaming, uploading and deleting. Without either, the feature is not even offered.
- `files_access` chooses what the explorer sees: `"home"` (the user's folder, the default), `"folders"` (only the folders in `files_roots`, each shown as a root, for example `files_roots = ["D:\\Shared", "E:\\Projects"]`) or `"all"` (every drive, with the user's own permissions; protected system folders stay read-only). The old `files_root` still works and is added to `files_roots`. Folders that do not exist are ignored; if none is left, the explorer stays off (fail closed). The configuration app has the same three choices on the Files page.
- Every path is resolved (`canonicalize`) and rejected if it falls outside the root; junctions and symbolic links that lead outside are also rejected.
- **Windows service:** the helper runs as SYSTEM, but the explorer and file receiving **never access the disk as SYSTEM**. Each operation impersonates the user signed in to the console (token from `WTSQueryUserToken`, only on the operation's thread, `RevertToSelf` guaranteed; if it fails, the helper exits). That user's NTFS permissions apply, created files are owned by them, the default root is their profile and the default receive folder is `<profile>\Downloads\OpenVNC`. With no user signed in (login screen) file operations are rejected; if another user logs on during the connection, they are rejected too (you need to reconnect).
- `files_max_mb` also limits each uploaded file.
- The root can never be deleted; a folder cannot be moved into itself.

## Lock the remote computer's mouse and keyboard

The **Lock the remote computer's mouse and keyboard** option (client bar, or the "..." menu on the phone) prevents someone at the remote machine from using the physical mouse and keyboard while you are in control. The remote machine shows a warning at the top of the screen.

- Requires control permission; `view_only` sessions get a refusal.
- Windows: `WH_KEYBOARD_LL`/`WH_MOUSE_LL` hooks that drop non-injected events. Does not use `BlockInput`.
- **Ctrl+Alt+Del always works** (Windows does not allow blocking that sequence), so whoever is at the machine can always take it back.
- Automatic release: when unchecked, when the session ends, when the connection drops, after 10 s without traffic from the client (the client sends a ping every 3 s while locked) and when the server process exits.
- Needs a process in the user's session: the tray (`--tray`) or, in the Windows service, the helper the service launches in the console session. A process stuck in session 0 cannot reach the user's desktop.
- Linux and macOS: answers "not supported".

## Audit events

Full list and SIEM integration in [enterprise.md](enterprise.md#5-audit-log).

## Known limitations

- VNC Auth (DES) only considers the first 8 characters of the password, uses a 56-bit key and does not encrypt the traffic. Keep it off (the default where there is a configuration option) and use `password_hash` or `auth_command`; turn it on only for legacy VNC clients, on a trusted network.
- OIDC SSO only in the native protocol; no direct SAML; see the bridges in [enterprise.md](enterprise.md#sso-oidc-saml-entra-id-okta-keycloak). Kerberos only through the central server ([central.md](central.md#active-directory-and-kerberos)).
- In the Windows service the default receive folder is `<profile>\Downloads\OpenVNC`; a Downloads folder redirection (known folder moved by GPO) is not followed. Set `files_dir` if you need another location.
- `require_central` closes every RFB connection (RFB does not carry a ticket): use the OpenVNC client with the native protocol.
- A local administrator (or any process with `SeDebugPrivilege`) can open the tray and the helper despite the DACLs; this is not a boundary against the machine's administrator.

## OIDC SSO: token reuse across hosts

- **Central server mode** (`machine` set): the ticket carries `openvnc_machine` and `jti`; the host rejects a ticket for another machine, a ticket without `jti` and reuse of the same `iss` + `jti` within the validity period.
- **Generic SSO mode** (IdP such as Entra ID, Okta, Keycloak, without `machine`): the ID token is only bound to the audience (`aud`, the client id). **Every host that accepts the same audience accepts the same token.** A compromised host (or a malicious operator on one of them) that receives the token can replay it on another host within the validity period. The reuse cache is per host and does not prevent this.
- Mitigation: set `OPENVNC_OIDC_HOST_ID=<host id>` in the server's environment (or `Verifier::require_host_binding` in code). The token then needs `openvnc_machine` equal to the id, or an `aud` containing `<id>` or `<client_id>:<id>`; configure the IdP to issue that claim/audience per machine. Without it the server logs a warning at startup and keeps the old behavior (compatibility).
- Alternative: a different client id (audience) per host or per group of hosts with the same trust level, and a short token lifetime.
- The reuse cache uses `iss` + `jti` when there is a `jti`; without `jti`, the hash of `header.payload` (the signature is left out because ES256 is malleable: `(r, s)` and `(r, n - s)` are both valid).
- The reuse cache is **persisted** in `<state_dir>\oidc-replay` (one `<key> <exp>` line per token, written with `sync_data` before accepting). On open, expired entries are discarded and the file is compacted (write to `.tmp` and atomic swap); it is also compacted when the lines exceed twice the live entries. Restarting the host does not allow reuse of a ticket that is still valid. If the file exists and cannot be read, or if the write fails, the token is rejected (fail closed). Limit of 100,000 live entries.

## Risks of the Windows service and the AD integration

| Risk | Status |
|---|---|
| Explorer and transfer as SYSTEM reaching the whole disk | Resolved: impersonation of the signed-in user per operation, root in the profile, refusal without a user (see [File explorer](#file-explorer)) |
| Kerberos: `spn` ignored, UPN different from `sAMAccountName`, local user winning over AD | Resolved in the central server (see [central.md](central.md#active-directory-and-kerberos)) |
| `jti` only in memory | Resolved: on-disk cache with expiry and cleanup (above) |
| `SendSAS` failure without warning | Resolved: log, warning to the client (`NOTICE` message, capability `0x0060`) and a dialog in the tray |
| `openvnc-config --stop` without elevation | Resolved: asks for UAC; if declined, shows a clear error |
| Another user process impersonating the tray | Mitigated: executable and parent process check, tray DACL (see [enterprise.md](enterprise.md#7-windows-service)) |
| Logoff and logon reusing the session number | Resolved: tray relaunched and pipe recreated with the new user's DACL |

The manual test procedures (they need real Windows, a domain and a console) are in [enterprise.md](enterprise.md#manual-service-tests) and [central.md](central.md#manual-tests-on-a-real-domain).

## Security tests

Live battery in `tests/security/battery.py` and end-to-end SSO (Keycloak on Podman) in `tests/security/sso_e2e.py` (details in [enterprise.md](enterprise.md#9-security-tests)).

## On-premises and enterprise deployment

See [enterprise.md](enterprise.md): offline operation, LDAP/AD, RADIUS, PAM, SSO and the production checklist.

On-premises central server (users, groups, per-machine permissions and short-lived tickets): see [central.md](central.md).
