# RFC 0001: OpenVNC native protocol 1.0

Status: 1.0, frozen. Protocol 1.0 is wire version `0` (header `Version = 0`, ALPN
`openvnc-quic/0`); the number on the wire does not change. Under ADR 0001 nothing described
here is ever changed, removed or reused: new features arrive as negotiated capabilities, and an
incompatible change is a new wire version next to this one. Reference implementation: `core/crates/openvnc-protocol`.

## Transport

Runs over TCP+TLS 1.3 or QUIC (ALPN `openvnc-quic/0`). Without TLS only in explicit test mode.
On QUIC, each logical channel (control, input, graphics, metadata) is its own stream; on TCP,
all messages share the same stream.

## Frame

All integers are big-endian.

| Field   | Type | Description                                |
|---------|------|--------------------------------------------|
| Version | u16  | `0` for protocol 1.0                       |
| Type    | u16  | message code                               |
| Flags   | u16  | reserved, must be `0`                      |
| Length  | u32  | payload size, default limit 16 MiB         |

### Version rule

CLIENT_HELLO and SERVER_HELLO always carry header version `0`, whatever range they announce:
released version-0 peers refuse any other header, so this is the only way a client that speaks
several versions can reach negotiation with them. Every message after the HELLO exchange
carries the version chosen in SERVER_HELLO. Frozen in `hello_version_rule`
(`openvnc-protocol/tests/stress.rs`).

Strings: `u16` length + UTF-8, at most 4096 bytes. Blobs: `u32` length + bytes.
Booleans: `u8` 0 or 1, any other value is an error. Leftover bytes in the payload are an error.

## Messages

| Code   | Name          | Payload |
|--------|---------------|---------|
| 0x0001 | CLIENT_HELLO  | min_ver u16, max_ver u16, n u16, caps u32[n], name str |
| 0x0002 | SERVER_HELLO  | ver u16, n u16, caps u32[n], na u8, methods u8[na], name str |
| 0x0003 | AUTH_REQUEST  | method u8, user str, secret (u16 + bytes) |
| 0x0004 | AUTH_RESULT   | ok bool, reason str |
| 0x0005 | OIDC_CONFIG   | issuer str, client_id str, scope str (only with AUTH_OIDC) |
| 0x0010 | DISPLAY_INFO  | width u16, height u16, name str |
| 0x0011 | FRAME_UPDATE  | seq u64, n u16, rects[n] = x,y,w,h u16, encoding u16, data blob |
| 0x0012 | FRAME_ACK     | seq u64 |
| 0x0020 | INPUT_EVENT   | 0: x u16, y u16, buttons u8; 1: keysym u32, down bool |
| 0x0021 | CURSOR_UPDATE | hot_x, hot_y, w, h u16 (max 256), rgba[w*h*4] |
| 0x0030 | CLIPBOARD     | text blob UTF-8 (max 1 MiB) |
| 0x0040 | FILE_OFFER    | id u32, name str (no directories), size u64 |
| 0x0041 | FILE_ACCEPT   | id u32, accepted bool |
| 0x0042 | FILE_CHUNK    | id u32, offset u64, data blob (max 1 MiB) |
| 0x0043 | FILE_END      | id u32, sha256 [32] |
| 0x0050 | FS_REQUEST    | id u32, op (see Remote file explorer) |
| 0x0051 | FS_RESPONSE   | id u32, reply (see Remote file explorer) |
| 0x0060 | INPUT_LOCK    | on bool |
| 0x0061 | INPUT_LOCK_STATE | on bool, reason str |
| 0x0070 | SCREEN_SELECT | index u8 |
| 0x0071 | SCREEN_INFO   | index u8, count u8 |
| 0x0080 | NOTICE        | text str |
| 0x00F0 | PING          | nonce u64 |
| 0x00F1 | PONG          | nonce u64 |
| 0x00FF | CLOSE         | code u16, reason str |

Rectangle encodings: 0 RAW (RGBA8), 1 ZLIB (RGBA8 compressed with zlib), 2 H264
(Annex B, always the full screen, continuous stream per session; only with VIDEO_H264).
Capabilities: 0x0001 TILE_RAW, 0x0002 TILE_ZLIB, 0x0010 CURSOR, 0x0020 CLIPBOARD_TEXT,
0x0030 FILE_TRANSFER, 0x0031 FS_EXPLORER (FS_REQUEST/FS_RESPONSE), 0x0040 INPUT_LOCK
(INPUT_LOCK/INPUT_LOCK_STATE), 0x0050 SCREEN_SELECT (SCREEN_SELECT/SCREEN_INFO), 0x0060 NOTICE,
0x0100 VIDEO_H264, 0x0200 AUTH_OIDC (the server sends OIDC_CONFIG right after SERVER_HELLO);
0x0101 reserved for AV1. Each message above is sent only when its capability was negotiated.
Authentication methods: 0 none, 1 password, 2 paired device, 3 OIDC ID token, 4 session
ticket (see below).
CLOSE codes: 0 normal, 1 protocol error, 2 authentication failure, 3 unsupported version,
4 limit exceeded, 5 server shutting down.

## Flow

1. The client sends CLIENT_HELLO. The server picks the common version and the intersection of
   capabilities and replies with SERVER_HELLO (or CLOSE 3).
2. The client sends AUTH_REQUEST with one of the accepted methods. The server replies with
   AUTH_RESULT; on failure, it closes the connection.
3. The server sends DISPLAY_INFO and starts sending FRAME_UPDATE. The client confirms with
   FRAME_ACK; the server keeps at most a small window of unacknowledged frames (flow control).
4. Input, clipboard and files flow in any order after authentication.

A message whose type the receiver does not know is a protocol error. That is safe only because
of the rule above: a peer never sends a message whose capability was not negotiated.

## Session ticket

A client opens two connections to the same host: RFB (screen, input) and this native channel
(files, monitors). When the RFB session needs local approval and has no credential, the second
connection would need a second approval. The session ticket avoids it:

1. The client lists the RFB pseudo-encoding `OPENVNC_TICKET` (-0x4F564E03) in SetEncodings.
2. Once the local user approves the RFB session, and only over TLS, the server answers a
   FramebufferUpdateRequest with a FramebufferUpdate of one rectangle: x, y, width and height 0,
   encoding `OPENVNC_TICKET`, followed by 32 random bytes (the ticket).
3. The client sends AUTH_REQUEST with method 4, an empty user and the 32 bytes as the secret.
   It uses method 4 only when SERVER_HELLO offers it.
4. The server accepts a ticket once, within 10 seconds, and only from the IP it was issued to.
   The channel gets the rights of an unauthenticated session, with the approval already given.
   An invalid ticket is logged as an authentication failure. It does not count for the lockout:
   it cannot be guessed (256 random bits), and an honest client whose ticket expired must not
   block its own address. A later refusal from the same IP ends both connections.

Without the pseudo-encoding or method 4 on either side, nothing changes: the second connection
asks for its own approval. Frozen vectors: `frozen_ticket_vector` (openvnc-rfb) and
`frozen_ticket_auth_request` (openvnc-protocol). The messages added after the first release are
frozen in `frozen_released_extensions` (openvnc-protocol).

## Remote file explorer

With FS_EXPLORER, the client sends FS_REQUEST and the server answers with FS_RESPONSE carrying the
same `id`. `op` starts with a tag u8:

| Tag | Op     | Fields |
|-----|--------|--------|
| 0 | ROOTS  | (none) |
| 1 | LIST   | path str |
| 2 | MKDIR  | path str |
| 3 | RENAME | from str, to str |
| 4 | DELETE | path str (recursive) |
| 5 | READ   | path str, offset u64, len u32 |
| 6 | WRITE  | path str, offset u64, overwrite bool, data (u32 + bytes, max 1 MiB) |

`reply` starts with a tag u8:

| Tag | Reply   | Fields |
|-----|---------|--------|
| 0 | OK      | (none) |
| 1 | ERROR   | message str |
| 2 | ROOTS   | n u16, path str[n] |
| 3 | ENTRIES | path str, n u32, entries[n] = name str, is_dir bool, size u64, modified u64 |
| 4 | DATA    | eof bool, data (u32 + bytes) |

Paths are absolute on the server and limited to the area it allows. The reference encoding is
`core/crates/openvnc-protocol/src/fsops.rs`.

## Security

- Limits are validated before any allocation; a decoding error closes the connection.
- File names with `/`, `\`, `:`, `..` or control characters are refused.
- Received files are only written after being accepted by the user and checked against the SHA-256.
- AUTH_REQUEST secrets never go to the log.
- An encoder never produces what a decoder refuses: the same limits and name checks apply on
  both sides. Every accepted encoding is canonical (decoding and encoding again gives the same
  bytes).
- Capability lists are negotiated without duplicates.

## Test vectors

The base messages of version 0 are frozen in `frozen_v0_base_messages`, written by hand from the
table above. Robustness (random round trips, mutations, truncations, hostile headers, a stream
split at random points, decoding cost) is covered by `openvnc-protocol/tests/stress.rs` and the
`native_feed` fuzz target.
