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

## Phase 8: code health and hardening

Findings from the codebase review of 2026-12-02 (about 49k lines of Rust).

### Unsafe code audit

About 275 `unsafe` occurrences, concentrated in Windows integration code.

- [x] **P1** Audit `servers/central/src/negotiate.rs` (47 occurrences, SSPI/Kerberos), starting with the manual `unsafe impl Send` and `unsafe impl Sync for Acceptor`: document why they are sound or remove them. (already documented: SSPI credential handles are safe to share between threads)
- [x] **P1** Audit `core/crates/openvnc-security/src/negotiate.rs` (32), `servers/reference/src/trayipc.rs` (39) and `servers/reference/src/winsvc.rs` (30). (every block already had a `SAFETY` comment)
- [x] **P2** Audit the capture code in `core/crates/openvnc-platform` (`windesk.rs`, `dxgi.rs`, `windows.rs`) and `servers/reference/src/userctx.rs`. (already documented; the 18 undocumented blocks were in `tray.rs`, `inputlock.rs`, `main.rs` of the host and an FFI test, now documented)
- [x] **P2** Every `unsafe` block carries a `// SAFETY:` comment, enforced by `clippy::undocumented_unsafe_blocks` (workspace lint).

### Panics on untrusted input

- [x] **P1** Check `unwrap()` outside tests on paths that handle network or external data in `core/crates/openvnc-security/src/oidc.rs` and `core/crates/openvnc-rfb/src/server.rs`. (no risk found: every `unwrap()` in `server.rs` is in tests; in `oidc.rs` they are `Some(..).unwrap()`, mutex locks and one guarded `expect`)
- [ ] **P2** Enable `clippy::unwrap_used` for non-test code in the core crates.

### Large files

These files are hard to review and cause merge conflicts when several people work in parallel. Split them by responsibility, without behavior changes.

- [ ] **P2** `clients/desktop/src/main.rs` (about 3100 lines).
- [ ] **P2** `servers/reference/src/main.rs` (about 2450 lines).
- [ ] **P2** `servers/config-app/src/main.rs` (about 2050 lines).
- [ ] **P2** `servers/central/src/api.rs` (about 1600 lines).

### Fuzzing and protocol freeze

- [ ] **P1** Native protocol 1.0 is frozen (`e630563`): confirm that frozen vector tests cover every message and capability before a public release, since any mistake is now permanent (ADR 0001).
- [ ] **P2** New `cargo-fuzz` targets for the security negotiation (VeNCrypt, SPNEGO) and for the central server API parsers.

### Documentation consistency

- [x] **P2** While TD-003 (Wayland) and TD-009 (TightVNC black image) are open, state these limitations in the README and in `docs/compatibility.md`. (TightVNC was already in `docs/compatibility.md`; Wayland caveat added to the README)

## Phase 9: multiprotocol client (single viewer)

Goal: the client becomes the single place for all of a user's remote
connections: remote screens (VNC, native, RDP), files (native, SFTP/SCP, FTP,
SMB) and, later, terminals (SSH). The host and the native protocol do not
change; for third-party protocols we are only a client, so ADR 0001 is not
affected.

### Architecture

- [x] **P1** ADR `docs/adr/0002-multiprotocol-client.md`: protocol families, interfaces, credential storage and naming. (Naming is still open.)
- [ ] **P1** Extract a protocol-agnostic `DisplaySession` interface from `openvnc-client` (`Session`, `Command`, `SessionEvent` in `core/crates/openvnc-client/src/lib.rs`): frame, input, clipboard, audio, resize. Refactor only, no new feature.
- [ ] **P1** Promote the desktop explorer's `FsClient` (`clients/desktop/src/explorer.rs`) to a shared `FileSession` interface, so the same explorer works for every file protocol.
- [ ] **P2** Connection catalog with a protocol field (protocol, host, credential, initial folder) and a shared credential vault backed by the system keychain.
- [ ] **P2** Extend `advisory.rs` with per-protocol warnings (FTP and Telnet without encryption, RDP without NLA, SMB1).

### Remote screen

- [x] **P1** RDP through [IronRDP](https://github.com/Devolutions/IronRDP) (Rust, MIT/Apache-2.0, tokio and rustls): `Session::spawn_rdp` in `openvnc-client` behind the `rdp` feature (`core/crates/openvnc-client/src/rdp.rs`), with NLA/CredSSP, certificate pin/TOFU, screen, keyboard and mouse. Not yet tested against a real server.
- [x] **P1** RDP in the desktop viewer: "Remote Desktop (RDP)" option (also chosen by port 3389) and a Windows user field (`DOMAIN\user`), calling `Session::spawn_rdp`; `rdp` feature on by default in `openvnc-desktop`, off in `openvnc-android`. Not yet tested against a real server.
- [ ] **P2** RDP clipboard (cliprdr), audio (rdpsnd), dynamic resize (displaycontrol), Kerberos with the session account (reusing Phase 2).
- [ ] **P2** Evaluate IronRDP maturity for H.264 (AVC444), RemoteApp and RD Gateway before promising them.
- [ ] **P3** Do not use FreeRDP (C, needs FFI and more unsafe code) unless IronRDP proves insufficient.

### Files

- [ ] **P2** SFTP and SCP with `russh` and `russh-sftp`.
- [ ] **P2** FTP and FTPS with `suppaftp` (plain FTP flagged as insecure).
- [ ] **P3** SMB: no mature pure Rust client yet; evaluate newer crates (`smb`/`smb-rs`). Do not link `libsmbclient` (GPL) into the Apache-2.0 code.

### Terminal

- [ ] **P3** `TerminalSession` interface with SSH (`russh`), reusing credentials and the catalog.

### Risks

- The name "OpenVNC" for a client that also speaks RDP, SFTP and SMB: decide early whether the client gets its own product name.
- Each protocol brings its own security surface and dependencies: every new protocol needs fuzzing of its parsers and a `cargo deny` license check.

## Phase 10: game controllers over the network (game mode)

Goal: someone plays on a friend's computer with their own Xbox or PlayStation
controller, and the game sees a real controller on the remote machine.

- [ ] **P1** ADR: new native protocol capability `gamepad` (announced by both sides, ADR 0001): messages for connect/disconnect of a pad, a full state report (buttons as a bitmask, sticks and triggers) and rumble back from the host. Frozen vector tests. Never over RFB.
- [ ] **P1** Client: read controllers with [`gilrs`](https://crates.io/crates/gilrs) (Rust, MIT/Apache-2.0; XInput, DualShock/DualSense, SDL mappings) and send state only on change, at up to 250 Hz, on an unreliable QUIC datagram (falls back to the stream on TCP).
- [ ] **P1** Host on Windows: virtual Xbox 360 or DualShock 4 pad through ViGEmBus (the driver is retired upstream; evaluate a maintained fork or a signed driver of our own before shipping). Host on Linux: `uinput` virtual pad.
- [ ] **P2** Up to 4 pads per session (couch co-op), per-pad slot shown in the HUD; rumble and DualSense lights back to the client.
- [ ] **P2** Permission: controllers count as `control`; the host can turn them off in OpenVNC Config next to "Game mode (beta)".
- [ ] **P2** Android client: Bluetooth controllers through the same `gilrs` path.
- [ ] **P3** Latency budget for play: low-latency capture/encode profile in game mode (H.264/HEVC hardware encode is a separate item).

## Suggested order

1. Phase 0 (stabilize and release v0.8.2).
2. Phase 1 and the Windows service from Phase 3 in parallel (they are separate modules).
3. Phase 2 (Kerberos on the central server, then the Windows client, then Linux and macOS).
4. Web panel and central server package (Phases 4 and 5), which unblock the pilot at a company.
5. The rest of Phases 4 to 7 according to feedback from the pilot.
6. Phase 8 P1 items (unsafe audit, panics on untrusted input, native protocol vector coverage) before the enterprise v1.0; the rest of Phase 8 opportunistically.
7. Phase 9: ADR and interface extraction first, then RDP, then SFTP/SCP and FTP, SMB last.

"Enterprise pilot" milestone: Phases 0, 1 and 2 (Windows) complete, plus the
Windows service, `require_central`, the installer firewall rule and the central server package.
