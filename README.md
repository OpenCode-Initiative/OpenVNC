# OpenVNC

<a href="https://play.google.com/store/apps/details?id=org.opencode.openvnc"><img alt="Get it on Google Play" src="https://play.google.com/intl/en_us/badges/static/images/badges/en_badge_web_generic.png" height="80"></a>

Open-source, modern remote access, compatible with the whole VNC ecosystem
(RFB 3.3/3.7/3.8, RFC 6143) and with a secure native protocol (TLS 1.3 over
QUIC, with TCP fallback). It runs 100% on your own network: no cloud, no
account with a third party, no outbound connections.

- **Client** for Windows, Linux, macOS and Android (graphical) plus a command
  line client for scripts and automation.
- **Server** for Windows (as a service, with a tray icon), Linux (X11 and
  Wayland) and macOS.
- **Central server** (optional, on-premises) with users, groups, machines and
  per-machine permissions, Active Directory login (LDAPS) and passwordless
  Kerberos login.
- Works with existing VNC servers and viewers (TigerVNC, TightVNC, RealVNC,
  UltraVNC, macOS Screen Sharing and others; see
  [docs/compatibility.md](docs/compatibility.md)).

Current version: see [VERSION](VERSION) and the
[GitHub releases](https://github.com/OpenCode-Initiative/OpenVNC/releases).

## Contents

- [Features](#features)
- [Components](#components)
- [Installation](#installation)
- [Quick start](#quick-start)
- [Using the clients](#using-the-clients)
- [Configuring the server](#configuring-the-server)
- [Security](#security)
- [Enterprise and Active Directory](#enterprise-and-active-directory)
- [Building from source](#building-from-source)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License](#license)

## Features

**Compatibility**

- RFB 3.3, 3.7 and 3.8 client and server, with None, VNC Auth and VeNCrypt
  (TLS 1.3) security types.
- Encodings: Raw, CopyRect, Hextile, ZRLE and Tight (including JPEG), plus the
  Cursor, DesktopSize and ExtendedDesktopSize pseudo-encodings.
- Keyboard, mouse and clipboard; automatic reconnect with backoff.

**Native protocol** ([docs/protocol-native.md](docs/protocol-native.md))

- QUIC with TCP+TLS fallback on the same port, TLS 1.3 only.
- Multiple sessions in tabs, file transfer and a remote file explorer.
- SSO with OpenID Connect (device code flow) and tickets from the central
  server.

**Other protocols (preview)** ([ADR 0002](docs/adr/0002-multiprotocol-client.md))

OpenVNC is growing into a single viewer for every kind of remote connection.

- RDP (Windows Remote Desktop) in the desktop viewer: tick "Remote Desktop
  (RDP)" on the connection screen (or use port 3389), then type the Windows
  user (`user` or `DOMAIN\user`) and password. Pure Rust (IronRDP), always
  with NLA, and the server certificate goes through the same pin and
  `known_hosts` trust as the rest of OpenVNC. Screen, keyboard and mouse
  only for now (no clipboard, sound or resize yet); not yet on Android.
  Building it needs Rust 1.94 (`rdp` feature of `openvnc-client`).
- Planned: SFTP/SCP, FTP/FTPS and SMB file sessions (see
  [docs/ROADMAP.md](docs/ROADMAP.md)).

**Security**

- TLS 1.3 everywhere it is enabled, with certificate pinning (`--pin`), trust
  on first use (`known_hosts`) or an internal CA.
- Passwords stored as Argon2id hashes, never accepted on the command line.
- Paired devices (per-device tokens that can be revoked).
- Brute-force lockout per IP, network allow list (`allowed_networks`,
  `lan_only`), approval by whoever is at the machine (`ask_before_accept`),
  idle timeout.
- Audit log in JSON lines, ready for a SIEM. Passwords, tokens and screen
  content are never logged.

**Enterprise**

- External authentication through any program (`auth_command`): LDAP, Active
  Directory, RADIUS with MFA, PAM, Kerberos.
- OIDC SSO with Entra ID, Okta, Keycloak, Google Workspace, Authentik and
  others.
- On-premises central server with AD groups, Kerberos SSO and per-machine
  permissions (`view`, `control`, `files`).
- Strict mode (`require_central`): the machine only accepts tickets from the
  central server.

## Components

| Binary | What it is |
|---|---|
| `openvnc-desktop` | Graphical client (egui). Tabs, saved connections, file explorer, central server catalog. Also built as the Android app. |
| `openvnc` | Command line client: `info`, `screenshot`, `type`, `native`, `central-login`. |
| `openvnc-host` | Reference server. RFB on port 5900 and the native protocol on 5901. On Windows it runs as the `OpenVNCServer` service with a tray icon. |
| `openvnc-config` | Setup wizard and settings screen for the server (Windows, Linux, macOS). |
| `openvnc-server` | **OpenVNC CentralServer**: optional corporate gateway. Connects to Active Directory and centralizes users, groups, machines and access permissions. |

Repository layout:

| Path | Contents |
|---|---|
| `core/crates/` | Rust libraries: protocol, RFB, codecs, transport, security, platform capture and input, C ABI (`openvnc-ffi`) |
| `clients/` | `cli`, `desktop` and `android` |
| `servers/` | `reference` (openvnc-host), `config-app` (openvnc-config), `central` (openvnc-server) |
| `packaging/` | Installers and packages per platform |
| `tests/`, `fuzz/` | Interoperability, security and end-to-end tests; cargo-fuzz targets |
| `docs/` | Architecture, protocols, security, compatibility and manuals |

## Installation

Download the package for your platform from the
[releases page](https://github.com/OpenCode-Initiative/OpenVNC/releases).
Every file follows one of two names:

| File | What it is | Who needs it |
|---|---|---|
| `OpenVNC-<version>-<os>-<arch>.<ext>` | **OpenVNC**: the viewer, the host (shares this computer's screen) and the configuration tool | Everyone |
| `OpenVNC-CentralServer-<version>-<os>-<arch>.<ext>` | **OpenVNC CentralServer**: the corporate gateway. Connects to Active Directory (LDAPS and Kerberos) and centralizes users, groups, machines, access permissions and audit | Companies only, installed once on a server |

`<os>` is `windows`, `linux`, `macos` or `android`; `<arch>` is `x86_64`,
`arm64` or `universal` (a single file for every architecture). For example
`OpenVNC-1.2.0-windows-x86_64.exe` or `OpenVNC-CentralServer-1.2.0-linux-x86_64.deb`.
Check the downloads against `SHA256SUMS.txt`.

Home users and small teams only need **OpenVNC**. The **CentralServer** is
optional: install it when a company wants people to sign in with their AD
account and wants one place to decide who can reach which machine, with which
permissions (see [docs/central.md](docs/central.md) and the
[Active Directory manual](docs/manual-active-directory.md)).

### Windows

Run `OpenVNC-X-windows-x86_64.exe` (requires administrator rights). The installer:

- copies `openvnc-desktop.exe`, `openvnc.exe`, `openvnc-host.exe` and
  `openvnc-config.exe` to `C:\Program Files\OpenVNC`;
- writes a base configuration to `%ProgramData%\OpenVNC\openvnc.toml` (only if
  it does not exist yet, with no password);
- opens the firewall for the server ports;
- creates and starts the **OpenVNCServer** service (LocalSystem, automatic
  start, restarts on failure);
- offers to open the **OpenVNC Config** wizard at the end.

Uninstalling stops and removes the service and the firewall rules.

### Linux

- Debian and Ubuntu: `sudo apt install ./OpenVNC-X-linux-x86_64.deb`
- Any distribution: extract `OpenVNC-X-linux-x86_64.tar.gz`, or run
  `OpenVNC-X-linux-x86_64.AppImage`.

The packages install `openvnc-desktop`, `openvnc-host` and `openvnc-config`
in `/usr/bin` with desktop entries. The server is not started automatically on
Linux: run it from your session or from a service manager (see
[Running the server](#running-the-server)). Screen capture supports X11 (with
MIT-SHM) and Wayland (through the desktop portal and PipeWire). The session type
is detected; set `OPENVNC_CAPTURE` to `wayland` or `x11` to force one.

On Wayland the desktop asks for permission to share the screen the first time
the host starts. If you let it remember the choice, the next starts do not ask
again. KDE and GNOME status:
[TD-003](docs/technical-debt/platform/TD-003-wayland-portal-real-frames.md).

`openvnc-host` needs the PipeWire library (`libpipewire-0.3`), also on X11. The
`.deb` installs it; with the `.tar.gz` or the AppImage, install it from your
distribution if it is missing.

### macOS

Open `OpenVNC-X-macos-universal.dmg` and drag the apps to Applications. Grant
**Screen Recording** and **Accessibility** permissions to the server when
macOS asks (System Settings, Privacy and Security).

### Android

Get it on
[Google Play](https://play.google.com/store/apps/details?id=org.opencode.openvnc),
or install `OpenVNC-X-android-universal.apk` (allow installation from this source when
asked). The app is the same client as the desktop version, with a virtual
mouse and the system keyboard.

## Quick start

1. On the machine to be accessed, open **OpenVNC Config** and finish the
   wizard: set a remote access password, an administration password, the
   allowed networks and whether the local user must approve each connection.
2. On the other machine, open **OpenVNC Viewer Client**, type the address (for
   example `10.0.0.5`) and the password, and click **Connect**.
3. On the first TLS connection the client shows the server certificate
   fingerprint. Compare it with the one shown on the server
   (`openvnc-host fingerprint`) and click **Accept and connect**. From then
   on the client requires the same certificate.

## Using the clients

### Addresses

| Format | Meaning |
|---|---|
| `host` | port 5900 |
| `host:N` | VNC display N, port 5900+N (`host:1` is 5901) |
| `host::port` | explicit port |

The native protocol listens by default on the VNC port + 1 (5901).

### Desktop and Android

- **New connection** (Ctrl+T) opens a tab; each tab is an independent session.
- **Side menu** (☰ button; on the phone also a swipe from the left edge) lists
  your saved connections and company sign-in profiles. Tap an item to use it, or
  edit, rename and delete it. Export and import (JSON) are there too.
- **Saved connections** keeps your hosts; the password is stored only if you
  check **Store the password on this device**.
- **Sign-in profiles** keep the central server address, CA and user of your
  company (Active Directory) login. The password is stored only if you check
  **Keep the password on this device**.
- **Connection sheet**: `openvnc-server sheet` prints the sign-in data and a
  QR code that sets up the profile and machine on the phone
  ([central.md](docs/central.md#connection-sheet-qr-code)).
- Stored passwords are encrypted with DPAPI on Windows and with an Android
  Keystore key on Android. On other systems they go in a file readable only by
  your user.
- **Computer ID**: each installed server has a 9-digit ID (shown in OpenVNC
  Config). In the client, type it instead of the address, or use **Computers on
  this network**. It is found by UDP broadcast (port 5902), so it does not cross
  VPNs or subnets; the ID is not a password. `discovery = false` turns it off.
- **Logs**: the client keeps its own activity for 7 days, or records nothing if
  turned off (side menu, **Activity log**, which also exports and clears it);
  older days are deleted at 00:00 or when the app opens. For longer retention,
  use the management server.
  The server keeps its audit for 24 hours by default, up to 90 days
  (`log_keep_days`, or the **Logs** screen of OpenVNC Config), and permanently
  deletes older events.
- **Advanced options**: TLS mode (pinning, TOFU, internal CA), exclusive
  access, **Sign in with your company account (SSO)** and the SSO provider CA.
- **Company sign-in** (central server): sign in once and pick a machine from the list.
  On a domain-joined computer with Kerberos enabled, the sign in uses your
  Windows (or Linux domain) session, with no password.
- File explorer and file transfer (when the server allows them).

Rendering uses OpenGL (glow) by default; set `OPENVNC_RENDERER=wgpu` to use
wgpu instead.

### Command line (`openvnc`)

The password never goes on the command line: use the `OPENVNC_PASSWORD`
variable or `--password-stdin`.

```sh
openvnc info host:1                                  # server information
openvnc screenshot host:1 -o screen.png              # saves the framebuffer as PNG
openvnc type host:1 --at 100,100 "text"              # clicks at 100,100 and types
openvnc native host:5901 -o screen.png               # native protocol (QUIC, falls back to TCP)
openvnc native host:5901 --transport tcp -o s.png    # forces TCP+TLS
openvnc native host:5901 --sso                       # OIDC SSO: shows a URL and a code
openvnc central-login https://central.corp.local:8443 --ca ca.pem
openvnc native pc-01 --central https://central.corp.local:8443 --central-ca ca.pem -o s.png
```

Connection options common to `info`, `screenshot`, `type` and `native`:

| Option | Effect |
|---|---|
| `--password-stdin` | reads the password from the first line of standard input |
| `--user NAME` | user name (directory account, or paired device id `dev-...`) |
| `--tls` | requires VeNCrypt (TLS 1.3), no downgrade to plaintext |
| `--pin SHA256` | pins the certificate fingerprint (implies `--tls`) |
| `--tofu-accept` | trust on first use: records a new host in `known_hosts` |
| `--tofu` | uses `known_hosts` without accepting new hosts |
| `--ca PEM` | extra CA to validate the certificate |
| `--exclusive` | asks for exclusive access (disconnects other clients) |
| `--timeout SECS` | total timeout, default 45 (covers the 30 s approval window) |

Run `openvnc <command> --help` for the full list.

## Configuring the server

### Configuration file

`openvnc-host` reads a TOML file. Without `--config`, it uses the
`OPENVNC_CONFIG` variable and then the default path:

| System | Default path |
|---|---|
| Windows | `%ProgramData%\OpenVNC\openvnc.toml` |
| Linux | `/etc/openvnc/openvnc.toml` |
| macOS | `/Library/Application Support/OpenVNC/openvnc.toml` |

Every key is optional and the defaults are safe: loopback only, view only, a
synthetic test screen instead of the real one, no password-less access.
Unknown keys are rejected, so a typo stops the server with a clear error. On
Windows, prefer editing through **OpenVNC Config**, which also adjusts the
firewall and restarts the service.

A typical configuration for a machine on the internal network:

```toml
listen = "0.0.0.0:5900"           # RFB (classic VNC clients)
native_listen = "0.0.0.0:5901"    # native protocol (QUIC + TCP/TLS)
capture = "native"                # real screen (default: "test-pattern")
view_only = false                 # accept keyboard and mouse
require_tls = true                # offer only TLS (VeNCrypt / native)
password_hash = "$argon2id$..."   # from: openvnc-host hash-password
allowed_networks = ["10.0.0.0/8"] # or lan_only = true
ask_before_accept = true          # the local user approves each session
max_clients = 2
```

### Main keys

| Key | Default | Description |
|---|---|---|
| `listen` | `127.0.0.1:5900` | RFB listen address |
| `native_listen` | off | native protocol address (QUIC and TCP/TLS on the same port) |
| `capture` | `test-pattern` | `native` captures the real screen |
| `view_only` | `true` | ignore client keyboard and mouse |
| `max_fps`, `max_clients` | `30`, `8` | frame rate and simultaneous clients |
| `name` | `OpenVNC` | desktop name shown to clients |
| `state_dir` | per user | certificate, paired devices, audit log, replay cache |
| `tls`, `require_tls` | `false` | offer TLS, or offer only TLS |
| `tls_cert`, `tls_key`, `tls_names` | self-signed | certificate from your CA, or SAN names of the generated one |
| `password_hash` | none | Argon2id hash of the remote access password |
| `password_env` | `OPENVNC_PASSWORD` | variable holding a plaintext password |
| `password_protected` | none | DPAPI-encrypted password for legacy VNC Auth clients (Windows) |
| `admin_password_hash` | none | protects the settings and "Stop the server" in the tray |
| `pairing`, `devices` | off | paired device authentication (requires TLS) |
| `allow_no_auth` | `false` | no password (loopback only) |
| `allow_attended` | `false` | no password, but the local user must accept on the spot |
| `ask_before_accept` | `false` | the local user approves every session |
| `idle_timeout_secs` | `60` | ends idle sessions (60 to 3600) |
| `lan_only`, `allowed_networks` | off, empty | accepted networks |
| `files_send`, `files_receive` | `false` | allow file transfer in each direction |
| `files_dir`, `files_max_mb`, `files_root` | Downloads, 1024, whole disk | receiving folder, size limit, explorer root |
| `audit_log` | `<state_dir>/audit.log` | JSON lines audit log |
| `auth_command`, `auth_timeout_secs` | none, 10 | external authentication program |
| `oidc_*` | none | OIDC SSO (see the enterprise manual) |
| `central_*`, `require_central` | none | central server integration |
| `central_manage` | `false` | settings and "Stop the server" need a central sign-in with a manage grant |
| `central_policy` | `false` | take settings set on the central server (fixed list of keys) |

The full reference, with every key, is in
[servers/reference/src/config.rs](servers/reference/src/config.rs).

### Server commands

```sh
openvnc-host --config openvnc.toml              # runs with a file
openvnc-host --listen 0.0.0.0:5900 --capture native --require-tls
openvnc-host hash-password                      # reads a password on stdin, prints the Argon2id hash
openvnc-host protect-password                   # Windows: DPAPI-encrypts a password for password_protected
openvnc-host fingerprint                        # SHA-256 of the TLS certificate (generates it if needed)
openvnc-host pair add "Alice laptop"            # pairs a device and shows its token once
openvnc-host pair list
openvnc-host pair revoke dev-...
```

Command line flags (`--listen`, `--capture`, `--max-fps`, `--tls`,
`--require-tls`, `--pairing`, `--native`, `--state-dir`, `--tray`) override the
file.

### Running the server

- **Windows**: the installer runs it as the **OpenVNCServer** service. Use
  `sc.exe query|stop|start OpenVNCServer`. Logs are in
  `C:\ProgramData\OpenVNC\logs`. Details in
  [docs/enterprise.md, section 7](docs/enterprise.md#7-windows-service).
- **Linux and macOS**: run `openvnc-host --config <file>` inside the graphical
  session that will be shared (screen capture needs access to the display).
  Use your desktop's autostart, or a user-level service (for example a
  `systemd --user` unit), to start it at login.

## Security

- Classic VNC (RFB without VeNCrypt) is **not encrypted** and VNC Auth uses
  only the first 8 characters of the password. Use `require_tls = true` on the
  server, and `--tls`, `--pin`, `--tofu` or `--ca` on the client. With legacy
  viewers on untrusted networks, use an SSH tunnel:

  ```sh
  ssh -L 5901:localhost:5901 user@server
  openvnc screenshot localhost:1 -o screen.png
  ```

- Never expose the ports to the internet: use a VPN for outside access, plus
  `allowed_networks` and the system firewall.
- Prefer `password_hash`, paired devices, `auth_command` or the central server
  over a shared plaintext password.

Threat model and details: [docs/security.md](docs/security.md). To report a
vulnerability, follow [SECURITY.md](SECURITY.md).

## Enterprise and Active Directory

Two dedicated manuals cover corporate deployments step by step:

- **[Active Directory manual](docs/manual-active-directory.md)**: AD login
  through the central server (LDAPS, group mapping, UPN, Kerberos SSO with SPN
  and keytab), AD login directly on each machine with `auth_command`, and
  rollout with GPO.
- **[Enterprise services manual](docs/manual-enterprise.md)**: central server
  deployment, OIDC SSO, strict central mode, the Windows service, auditing and
  SIEM, network restrictions and the production checklist.

Reference documents: [docs/central.md](docs/central.md) (central server) and
[docs/enterprise.md](docs/enterprise.md) (server features for enterprises).

## Building from source

Requires stable Rust 1.85 or newer.

```sh
cargo build --workspace --release
cargo test --workspace
cargo run -p openvnc-desktop                        # graphical client
cargo run -p openvnc-cli -- info host:1             # command line client
cargo run -p openvnc-host -- --capture native     # server
```

Packages and installers (output in `dist/`, see
[packaging/README.md](packaging/README.md)):

```sh
make all        # Windows, Linux, macOS and Android
make linux      # a single platform: windows, linux, macos, android
```

Fuzzing: `cd fuzz && cargo +nightly fuzz run rfb_feed` (targets `rfb_feed`,
`codecs`).

## Documentation

| Document | Topic |
|---|---|
| [docs/manual-active-directory.md](docs/manual-active-directory.md) | Active Directory integration manual |
| [docs/manual-enterprise.md](docs/manual-enterprise.md) | Enterprise services manual |
| [docs/central.md](docs/central.md) | Central server reference |
| [docs/enterprise.md](docs/enterprise.md) | Enterprise features of the server |
| [docs/security.md](docs/security.md) | Security model |
| [docs/compatibility.md](docs/compatibility.md) | Tested VNC servers and viewers |
| [docs/architecture.md](docs/architecture.md), [ARCHITECTURE.md](ARCHITECTURE.md) | Architecture |
| [docs/protocol-rfb.md](docs/protocol-rfb.md), [docs/protocol-native.md](docs/protocol-native.md), [PROTOCOL.md](PROTOCOL.md) | Protocols |
| [docs/adr/](docs/adr/) | Architecture decisions, including multiprotocol support (ADR 0002) |
| [docs/abi/c-api.md](docs/abi/c-api.md) | C ABI for other languages |
| [docs/ROADMAP.md](docs/ROADMAP.md), [PLAN.md](PLAN.md) | Roadmap |

## Contributing

Questions, ideas and show-and-tell go to
[GitHub Discussions](https://github.com/OpenCode-Initiative/OpenVNC/discussions); issues are for
confirmed bugs and planned work.

Read [CONTRIBUTING.md](CONTRIBUTING.md) and [GOVERNANCE.md](GOVERNANCE.md).
Every change goes in through a pull request against `main`; CI runs
automatically on the pull request and only tests (nothing is published).
Releases are generated only when a pull request is merged into `main`.

## License

[Apache-2.0](LICENSE). © OpenCode Initiative. Developed by Ferrazio.

Release files are signed by Ferrazio; see [docs/verify.md](docs/verify.md) to check a download.
