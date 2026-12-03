# OpenVNC enterprise roadmap

Goal: a large company installs a central server connected to Active
Directory. Employees open the client on their own machine (Windows, Linux or
macOS already signed in to the domain) and connect **with the account of the active session**, without
typing a password. Only people in the right AD group get in, only to the allowed
machines, only from inside the VPN, with everything audited.

Status on 2026-11-28 (v0.8.1 released, `main` at `d41eefe`).

## Where we are

| Piece | Today | Missing for the enterprise scenario |
|---|---|---|
| Central server | **Local** users and groups with password hashes, per-machine permissions, 120 s ES256 ticket, brute force lockout, auditing, administration CLI | AD login, AD groups, Kerberos (Windows session), network filter, web panel, high availability, installation package |
| Machine server (host) | TLS, `allowed_networks`, `auth_command` (LDAP/AD/RADIUS/PAM script), OIDC, accepts the central ticket, approval by whoever is at the machine, auditing | Enforce the central server (`require_central`), run as a system service (login screen and UAC), automatic enrollment in the central server, persistent `jti` |
| Clients (desktop, CLI, Android) | Password, pairing, OIDC, central mode with user and password, connection catalog | Use the account signed in to the system (SSPI/GSSAPI), show "signed in as DOMAIN\user", policies via GPO/MDM |
| Distribution | Inno Setup installer (Windows), .deb, tar.gz, DMG, APK without a production signature | MSI for GPO/Intune, ADMX templates, code signing, automatic updates, central server package |

Priority legend: **P0** blocks enterprise use, **P1** needed
for production, **P2** desirable, **P3** future.

## Phase 0: stabilize what exists (now)

- [ ] **P0** CI fully green on `main` (fixes pushed in `d41eefe`) and APK built by the pipeline.
- [x] **P0** `openvnc-host.exe` without `-c` closes on its own on Windows: find the default configuration path and show the error.
- [ ] **P0** Confirm that the server starts on its own after a Windows reboot.
- [ ] **P1** Change the test password of the staging environment.
- [ ] **P1** Run the full battery (`tests/security/battery.py`, `central_e2e.py`, `sso_e2e.py`) against the binaries of the next version.
- [ ] **P1** Release v0.8.2 with the post-v0.8.1 changes (catalog, key bar, ultra fast mode, screen rotation).
- [x] **P2** `clients/android/Cargo.toml` with `[lints] workspace = true` and without the `windows_subsystem` warning in the Android build.

## Phase 1: central server integrated with AD (identity)

Goal: the central server stops having its own users and starts trusting AD.

- [x] **P0** Login over LDAPS to AD (bind with the user's account, never LDAP without TLS), configurable internal CA. (code ready, manual test on a real domain pending)
- [x] **P0** Read the user's groups, including nested ones (`memberOf` with the rule `1.2.840.113556.1.4.1941`). (code ready, manual test on a real domain pending)
- [x] **P0** Map AD groups to permissions: `AD group -> machines or OU -> permissions (view, control, files, clipboard, approval)`. (code ready, manual test on a real domain pending)
- [x] **P0** Reject disabled, locked out or expired accounts, or accounts with an expired password (`userAccountControl`, `accountExpires`, `pwdLastSet`). (code ready, manual test on a real domain pending)
- [x] **P0** `allowed_networks` on the central server too (only accepts the VPN and internal network ranges).
- [x] **P0** On the host: `require_central = true` (rejects local password, pairing and direct OIDC; only the central ticket).
- [ ] **P1** Central server service account with read-only access to AD; secret kept out of the configuration file (system vault or protected variable).
- [x] **P1** Short group cache with revalidation when the ticket is issued (removal from a group takes effect in minutes, not at the next session).
- [ ] **P1** Machine list coming from AD (computers OU) instead of manual registration.
- [x] **P1** Local central server users only for emergencies ("break glass"), off by default and audited.
- [x] **P1** UPN different from `sAMAccountName` resolved through LDAP (password and Kerberos), `spn` checked in the ticket and configurable local vs. AD precedence (`user_precedence`). (code ready, manual test on a real domain pending)
- [ ] **P2** Multiple domains and forests (trust relationships) and `DOMAIN\user`.

Done when: an AD user in the `VNC-Support` group can only reach the mapped
machines; after leaving the group or having the account disabled, the next ticket is denied.

## Phase 2: single sign-on with the active session account (the main point)

Goal: the client discovers the account signed in to the system and proves that identity to the
central server **without asking for a password**. The enterprise standard for this is Kerberos
(SPNEGO / `Authorization: Negotiate`), the same one used by IIS, SQL Server and
intranet browsers.

### Central server

- [x] **P0** Endpoint `POST /api/login/negotiate` accepting SPNEGO/Kerberos. (code ready, manual test on a real domain pending)
- [ ] **P0** SPN `HTTP/central.corp.local` registered on the service account and keytab protected on the server.
- [x] **P0** Kerberos ticket validation (on Windows via SSPI; on Linux via GSSAPI/MIT or Heimdal), replay protection, synchronized clock (NTP) documented. (code ready; replay blocked by Kerberos itself and NTP documented in docs/central.md; manual test pending)
- [x] **P1** Groups read from the ticket PAC or through LDAP (Phase 1), with the same permission rule. (done through LDAP; PAC not yet)
- [ ] **P1** Require Kerberos with AES (reject RC4) and document the required domain policy.

### Windows client

- [x] **P0** Detect whether the machine is in the domain and which account owns the session (`GetUserNameExW`, `NetGetJoinInformation`).
- [x] **P0** Get the ticket with SSPI (`AcquireCredentialsHandle` + `InitializeSecurityContext`, Negotiate package), never seeing the password. (code ready, manual test on a real domain pending)
- [x] **P0** Client screen: "Signed in as CORP\jdoe" and a "Use another account" button (falls back to user and password).
- [ ] **P1** Machines joined only to Entra ID (no on-premises AD): silent OIDC login through WAM (Windows session token).

### Linux client

- [x] **P0** Use the session's Kerberos cache (machine in the domain with SSSD/realmd or `kinit`), via GSSAPI. (code ready, not compiled or tested on Linux)
- [x] **P1** Clear message when there is no ticket ("run kinit" or "log in to the domain").

### macOS client

- [ ] **P1** GSSAPI with the system ticket (Mac bound to AD or with Apple's Kerberos SSO extension).
- [ ] **P2** Platform SSO (Entra ID) for Macs without AD.

### Mobile (Android, then iOS)

- [ ] **P1** The phone has no domain account: OIDC login (Entra ID, ADFS, Keycloak) with MFA, and the central server exchanges the token for a ticket.
- [ ] **P2** Configuration managed through MDM (central server address, CA, local password lockdown).

### On the target machine

- [ ] **P1** Show whoever is at the machine the real name of who is connecting ("CORP\jdoe wants to access"), taken from the signed ticket.
- [ ] **P2** Optional rule: only accept if the user signed in on the target is the machine's owner or approves.

Done when: on Windows and Linux in the domain, the client connects without
asking for a password, the audit log records `CORP\jdoe`, and the same account outside the
group is rejected.

## Phase 3: host ready for enterprise production

- [x] **P0** Windows server as a **system service** (today it is a scheduled task at logon): works before login, on the locked screen and on user switching. (code ready, manual test pending)
- [x] **P0** Capture and input on the secure desktop (login screen, UAC, Ctrl+Alt+Del via `SendSAS`), with one helper process per session (`WTSGetActiveConsoleSessionId`, `CreateProcessAsUser`). (code ready, manual test on the login screen and UAC pending)
- [ ] **P0** Automatic host enrollment in the central server using the AD computer account or an AD CS certificate (no more secrets copied by hand).
- [x] **P1** Ticket `jti` stored on disk (`<state_dir>\oidc-replay`, with expiry, cleanup and fail closed).
- [x] **P0** Service file explorer and file transfer running as the signed-in user (impersonation per operation, root in the profile, refusal without a user). (code ready, manual test pending)
- [x] **P1** Warning to the client and to the tray when `SendSAS` fails. (code ready, manual test pending)
- [x] **P1** `openvnc-config --stop` asks for UAC or fails with a clear message. (code ready, manual test pending)
- [x] **P1** Tray pipe: checks the client's executable and parent process, tray DACL, pipe and tray recreated on every logon and logoff. (code ready, manual test pending)
- [x] **P1** Explorer scope chosen on the server: user folder, a list of folders or every drive (`files_access`, `files_roots`), also in the configuration app.
- [ ] **P2** Follow the Downloads folder redirection (known folder) when the service receives files.
- [ ] **P1** Installer creates a firewall rule opening the port only to the VPN networks.
- [ ] **P1** Host certificate issued by the internal CA and renewed automatically.
- [ ] **P1** Clipboard channel (the `clipboard` permission exists in the central server but is not enforced yet).
- [ ] **P2** Linux: systemd service with access to the login screen (GDM/SDDM) and real Wayland (TD-003).
- [ ] **P2** macOS: ScreenCaptureKit and TCC permissions (TD-002), installation through an MDM profile (PPPC).

## Phase 4: administration and governance

- [ ] **P0** Web administration panel on the central server (only the CLI today), with AD login and roles (administrator, auditor, operator).
- [ ] **P1** Audit forwarding to a SIEM (syslog/CEF, JSON), with a hash chain to detect tampering.
- [ ] **P1** Per-group policies: allowed hours, maximum session length, idle time, require approval, forbid files.
- [ ] **P1** Additional MFA for sensitive groups (servers, executives) when the ticket is issued.
- [ ] **P2** Just-in-time access: request, manager approval and temporary grant.
- [ ] **P2** End active sessions from the panel and see who is connected where.
- [ ] **P2** Optional session recording, with a notice to the user (LGPD).
- [ ] **P2** Access reports by user, machine and period.

## Phase 5: operations and scale

- [ ] **P0** Central server package: Windows service (MSI), .deb/.rpm with systemd and a container image.
- [ ] **P1** Storage: replace `store.json` with SQLite (single instance) and PostgreSQL (multiple nodes).
- [ ] **P1** High availability: two or more central servers behind a load balancer, shared login sessions (in memory today: a restart drops everyone).
- [ ] **P1** Documented backup and restore, rotation of the ticket signing key.
- [ ] **P1** Client and host MSIs for GPO and Intune, with ADMX/ADML templates for the settings.
- [ ] **P1** Code signing: Authenticode on Windows, notarization on macOS, production key for the APK.
- [ ] **P2** Automatic updates with signed packages and a channel controlled by the company.
- [ ] **P2** Metrics (Prometheus) and health checks for the central server and the hosts.

## Phase 6: platform and feature coverage

- [ ] **P1** Remote audio (pending item from the previous request).
- [ ] **P2** macOS validated on a real Mac (TD-002).
- [ ] **P2** Wayland with the real portal on GNOME and KDE (TD-003).
- [ ] **P3** TightVNC 2.x on Windows with a black image (TD-009).
- [ ] **P3** iOS client and Web client (WASM).
- [ ] **P3** AV1 and a stable FFI with bindings (Phase 5 of `PLAN.md`).

## Phase 7: compliance and trust

- [ ] **P1** Threat model of the enterprise scenario (central server, AD, Kerberos, host) reviewed.
- [ ] **P1** External penetration test before the enterprise v1.0.
- [ ] **P1** SBOM in every release and reproducible builds.
- [ ] **P2** LGPD documentation: notice to the machine's user, audit retention, legal basis.
- [ ] **P2** Step-by-step deployment guide (AD, SPN, internal CA, VPN, GPO) with an automated test lab (Samba AD in a container in CI).

## Suggested order

1. Phase 0 (stabilize and release v0.8.2).
2. Phase 1 and the Windows service from Phase 3 in parallel (they are separate modules).
3. Phase 2 (Kerberos on the central server, then the Windows client, then Linux and macOS).
4. Web panel and central server package (Phases 4 and 5), which unblock the pilot at a company.
5. The rest of Phases 4 to 7 according to feedback from the pilot.

"Enterprise pilot" milestone: Phases 0, 1 and 2 (Windows) complete, plus the
Windows service, `require_central`, the installer firewall rule and the central server package.
