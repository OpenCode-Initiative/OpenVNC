# ADR 0002: the client is a single viewer for several protocols

- Status: accepted
- Date: 2026-12-03

## Context

People reach their computers through more than one protocol: VNC and the
OpenVNC native protocol, RDP for Windows servers, and SFTP, SCP, FTP or SMB to
move files. Today they need one tool for each. We want the OpenVNC client to
be the single place for all of these connections.

The host, the native protocol and the management API do not change. For
third-party protocols OpenVNC is only a client, so ADR 0001 is not affected:
we never define those protocols, we follow their specifications.

## Decision

1. **Protocol families.** Every protocol belongs to one family, with one
   interface the UI talks to:
   - remote screen: `Session` in `openvnc-client` (RFB, native, RDP);
   - files: a shared `FileSession` interface (native, SFTP/SCP, FTP/FTPS,
     SMB), promoted from the desktop explorer's `FsClient`;
   - terminal, later: `TerminalSession` (SSH).
2. **Remote screen API stays the same.** RDP is started with
   `Session::spawn_rdp` and produces the same `SessionEvent`s and
   `SharedFrame` as RFB and the native protocol, so the viewers draw it
   without changes. Events that only make sense for one protocol are simply
   never emitted by the others.
3. **Pure Rust, permissive licenses.** RDP uses IronRDP (MIT/Apache-2.0,
   tokio, rustls). FreeRDP is not used (C code through FFI). `libsmbclient`
   is never linked (GPL). Every new dependency passes `cargo deny`.
4. **Same trust model for every protocol.** Server certificates go through
   `ClientTls` (pin, TOFU with `known_hosts`, or WebPKI). A server is never
   accepted blindly, even when the upstream examples do so. RDP always uses
   NLA (CredSSP); standard RDP security is off. Passwords are never logged and
   are hidden from `Debug`.
5. **Opt-in while young.** Each new protocol is behind a cargo feature of
   `openvnc-client` (`rdp` for RDP) until it is verified against real servers.
   IronRDP needs Rust 1.94 or newer, above the workspace MSRV (1.85), which
   only applies to builds that turn the feature on.
6. **Weak protocols are flagged.** Plain FTP, Telnet, RDP without NLA and SMB1
   produce a warning through `advisory.rs`, as legacy VNC authentication does.

## Consequences

- The viewers gain RDP by adding a connection type that calls
  `Session::spawn_rdp`; no other UI change is needed for the first version.
- First RDP version: screen, keyboard (US scancodes, Unicode for the rest)
  and mouse with wheel. Clipboard, audio, dynamic resize, Kerberos with the
  session account and RD Gateway come later.
- Each protocol brings its own attack surface: its parsers need fuzzing and
  its dependencies a license and advisory check.
- The product name ("OpenVNC" for a client that also speaks RDP and SFTP) is
  still open.
