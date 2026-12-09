# Unattended deployment

Install and configure OpenVNC from scripts, GPO, Intune or any software
distribution tool. Two programs can be configured:

| Program | What it is | Installer | Command |
|---|---|---|---|
| OpenVNC | viewer, and the host that shares this computer's screen | `OpenVNC-<version>-windows-x86_64.exe` | `openvnc-host setup` |
| OpenVNC CentralServer | corporate gateway: Active Directory, centralized users, machines and access permissions | `OpenVNC-CentralServer-<version>-windows-x86_64.exe` | `openvnc-server setup` |

`setup` only changes what you pass, so it can be run again. It validates the
whole configuration before writing it.

## Secrets

Passwords are **never** accepted on the command line, where they would show up
in the process list, shell history and deployment logs. Pass a file with the
secret on its first line, or `-` to read standard input (the commands only;
installers need a file). Delete the source file after deploying.

- Host and administrator passwords are stored as Argon2id hashes.
- The machine secret is stored in the host configuration file.
- The Active Directory service account password is copied to
  `<state_dir>/ldap-bind-password`, because the server needs it to sign in.

On Windows the installers restrict the data folder to Administrators and
SYSTEM. On Linux and macOS keep it readable by the service user only.

## Windows

Installer parameters are `/NAME=value`; the matching command flag is shown in
the tables below. Common installer switches: `/VERYSILENT`,
`/SUPPRESSMSGBOXES`, `/NORESTART`, `/LOG=file`. Exit code `0` means success;
`10` means the files were installed but the configuration failed (see
`%ProgramData%\OpenVNC\setup.log` for the host).

Values cannot contain `"` or end with `\`. A `-q` switch does not exist in the
installers; use `/VERYSILENT`.

```bat
OpenVNC-1.2.0-windows-x86_64.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART ^
  /RCNETWORKS=192.168.1.0/24,10.2.0.0/24 /PASSWORDFILE=C:\deploy\remote.txt ^
  /ADMINPASSWORDFILE=C:\deploy\admin.txt /LOGDAYS=30

OpenVNC-CentralServer-1.2.0-windows-x86_64.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART ^
  /LISTEN=0.0.0.0:5899 /URL=https://vnc.corp.local:5899 /RCNETWORKS=10.0.0.0/8 ^
  /ADMINUSER=root /ADMINPASSWORDFILE=C:\deploy\server-admin.txt
```

GPO: run the line from a computer startup script, with the files in a share
readable by computer accounts only. Intune: package the installer and the files
as a Win32 app, use the line as the install command and treat `10` as failure.

## Linux and macOS

Command flags are the same as the installer parameters. `-q`/`--quiet` prints
nothing on success; the exit code is `0` on success.

```sh
sudo openvnc-host --config /etc/openvnc/openvnc.toml setup --quiet \
  --rc-networks 192.168.1.0/24 --password-file /root/remote.txt

# the server package runs as the openvnc-server user
sudo cat /root/server-admin.txt | sudo -u openvnc-server openvnc-server \
  --config /etc/openvnc-server/server.toml setup --quiet \
  --admin-user root --admin-password-file -
sudo systemctl restart openvnc-server
```

Packages take no parameters and do not read answer files: install, run `setup`,
restart the service. For the firewall, see [Network access](#network-access).

## Network access

### Ports and transports

| Port | Protocol | Used for | If blocked |
|---|---|---|---|
| 5900 | TCP | Screen, keyboard, mouse, sound | No connection. |
| 5901 | UDP (QUIC) | Files, monitors, input lock | The app falls back to TCP on the same port. |
| 5901 | TCP (TLS 1.3) | The same, when UDP is not accepted | Only QUIC is left. |
| 5902 | UDP | Finding computers on the local network | The search finds nothing. |
| 5899 | TCP | Management server, only if installed | No central sign-in. |

A company that does not accept UDP can block it: connections keep working over
TCP. The exception is the search, which only exists over UDP: type the
computer's IP or name, or use the management server. The search also does not
cross routers or most VPNs.

### Firewall permission at installation

| System | What happens |
|---|---|
| Windows | The installer asks under "Network access" (checked by default). Public networks are a separate option, unchecked. Silent installs follow the defaults; `/MERGETASKS="!firewall"` leaves the firewall alone. Updates keep your choices. |
| Linux (`openvnc` .deb) | Asks when `ufw` or `firewalld` is active, and opens the ports to private addresses only. The default answer, used by unattended installs, is no. Preseed `openvnc/firewall` to change it. |
| Linux (AppImage, tar.gz, `openvnc-server`) | Nothing is changed: open the ports yourself. |
| macOS | The system asks for incoming connections and local network access on first use. The server's `install.command` asks before changing the firewall. |
| Android | Network access is granted at installation; the system has no question to show. |

If a Windows computer cannot be found or reached, open OpenVNC Config and save:
it recreates the rules.

## Host parameters

`--config <file>` is required. On Windows it is
`%ProgramData%\OpenVNC\openvnc.toml`.

| Command flag (installer) | Default | What it does and affects |
|---|---|---|
| `--rc-networks` (`/RCNETWORKS`) | local network | CIDR list allowed to connect. Also limits the Windows firewall rules. |
| `--lan-only` (`/LANONLY`) | `true` | Refuses public addresses, even if listed above. |
| `--port` (`/PORT`) | `5900` | VNC port; the native protocol uses port + 1. Discovery stays on UDP 5902. |
| `--name` (`/NAME`) | computer name | Name shown to clients. |
| `--discovery` (`/DISCOVERY`) | `true` | Answers searches by computer ID on the local network. |
| `--password-file` (`/PASSWORDFILE`) | none | Remote access password (8 characters or more). Replaces any previous one, including legacy VNC compatibility. |
| `--admin-password-file` (`/ADMINPASSWORDFILE`) | none | Protects local settings and stopping the host. |
| `--ask-before-accept` (`/ASKBEFOREACCEPT`) | `false` | Allows connecting without a password if the local user approves each time. |
| `--view-only` (`/VIEWONLY`) | `false` | Viewers cannot use mouse and keyboard. |
| `--quality` (`/QUALITY`) | `client` | `client`: the viewer chooses (ultra fast mode). `prefer-optimized`: every session gets up to 15 frames per second and, on Windows, no wallpaper, animations or shadows. `force-optimized`: the same, and always 256 colors. |
| `--files-send` (`/FILESSEND`) | `false` | Allows copying files from this computer. |
| `--files-receive` (`/FILESRECEIVE`) | `false` | Allows copying files to this computer. |
| `--files-root` (`/FILESROOT`) | whole disk | Limits the file explorer to one folder. |
| `--game-mode` (`/GAMEMODE`) | `false` | Game mode (beta): full quality, up to 60 frames per second and low delay for every session, with much more network use. Overrides `--quality`. See [game-mode.md](game-mode.md). |
| `--audio` (`/AUDIO`) | `false` | Viewers can hear what the computer is playing (never the microphone), after turning on "Sound". About 400 kbit/s per viewer. Windows hosts only. |
| `--idle-minutes` (`/IDLEMINUTES`) | `1` | Ends a session without input after this time (1 to 60). |
| `--log-days` (`/LOGDAYS`) | `1` | Days of audit log kept (1 to 90). Older events are deleted. |
| `--server-url` (`/SERVERURL`) | none | Management server (`https://`): sign-in, audit forwarding, orders. Needs the next two. |
| `--machine-id` (`/MACHINEID`) | none | Id of this computer on the server. |
| `--machine-secret-file` (`/MACHINESECRETFILE`) | none | Secret shown when the machine was added on the server. |
| `--server-ca` (`/SERVERCA`) | system roots | CA exported with `openvnc-server export-ca`. |
| `--require-server` (`/REQUIRESERVER`) | `false` | Only sessions authorized by the server get in: passwords and pairing stop working. |

Register the machine on the server first (`openvnc-server machine add`, see
`docs/central.md`) to get the id and secret. Setting `--server-url` also
requires the native protocol, which `setup` enables.

## Server parameters

`--config <file>` names the server configuration. On Windows it is
`%ProgramData%\OpenVNC Server\server.toml`.

| Command flag (installer) | Default | What it does and affects |
|---|---|---|
| `--listen` (`/LISTEN`) | `127.0.0.1:5899` | Use `0.0.0.0:5899` so other computers can reach the server. |
| `--url` (`/URL`) | `https://127.0.0.1:5899` | Address hosts and clients use; it is also in the certificate and tickets. |
| `--rc-networks` (`/RCNETWORKS`) | all | CIDR list allowed to reach the server. |
| `--admin-user` (`/ADMINUSER`) | none | First administrator. An existing user is left unchanged. |
| `--admin-password-file` (`/ADMINPASSWORDFILE`) | none | Password of that administrator. |
| `--ldap-url` (`/LDAPURL`) | none | Domain controller, `ldaps://` only. |
| `--ldap-domain` (`/LDAPDOMAIN`) | none | DNS domain, for example `corp.local`. |
| `--ldap-netbios` (`/LDAPNETBIOS`) | none | NetBIOS name, for example `CORP`. |
| `--ldap-base-dn` (`/LDAPBASEDN`) | none | Search base, for example `DC=corp,DC=local`. |
| `--ldap-bind-dn` (`/LDAPBINDDN`) | none | Read-only service account. |
| `--ldap-bind-password-file` (`/LDAPBINDPASSWORDFILE`) | none | Its password. |
| `--ldap-ca` (`/LDAPCA`) | system roots | Internal CA of the domain controllers. |
| `--ldap-group` (`/LDAPGROUP`) | none | `GROUP_DN=group` or `GROUP_DN=group:admin`. Repeatable as a flag (replaces all mappings); the installer accepts one. |
| `--skip-ldap-check` (`/SKIPLDAPCHECK=1`) | off | Does not test the directory connection during setup. |

With LDAP settings, `setup` signs in with the service account and fails without
changing the configuration if it cannot. The test does not cover user sign-in
or group mapping. With LDAP configured, local users (including `--admin-user`)
only work if `local_users = true` is set in the file.

Not covered by parameters: Kerberos (the SPN and keytab are created in the
domain, see `docs/manual-active-directory.md`), machines, grants and clients
(`openvnc-server machine|grant|client`).

## Status

Not yet verified end to end: the installer parameters, the Active Directory
check against a real domain, and the Linux and macOS packages.
