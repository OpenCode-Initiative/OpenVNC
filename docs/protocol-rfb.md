# RFB in OpenVNC

## Handshake by version
| Step | 3.3 | 3.7 | 3.8 |
|---|---|---|---|
| Security | server chooses (u32) | list of types, client chooses | same as 3.7 |
| SecurityResult with None | not sent | not sent | sent |
| Failure reason | no | no | string |

## Encodings
| Encoding | ID | Priority |
|---|---|---|
| Raw | 0 | P0 |
| CopyRect | 1 | P0 |
| Hextile | 5 | P0 |
| ZRLE | 16 | P0 |
| Tight | 7 | P1 |
| Cursor | -239 | P1 |
| DesktopSize | -223 | P1 |
| ExtendedDesktopSize | -308 | P2 |

## OpenVNC pseudo-encodings

Private extensions. A server sends them only to a client that listed them in
SetEncodings, so other VNC clients never see them.

| Name | ID | Purpose |
|---|---|---|
| OPENVNC_GAME | -0x4F564E01 | game mode hint and messages |
| OPENVNC_AUDIO | -0x4F564E02 | the host's sound |
| OPENVNC_TICKET | -0x4F564E03 | session ticket (see RFC 0001) |
| OPENVNC_FORMAT_MARK | -0x4F564E04 | where a new pixel format starts |

### OPENVNC_FORMAT_MARK

RFB has no way to tell the client where a new pixel format starts, so an
update already on the wire when the client sends SetPixelFormat (game mode
sends updates ahead of the request) would be read in the wrong format.

- For each SetPixelFormat it processes, the server puts one header-only
  rectangle (x, y, width and height 0, this encoding, no data) at the start of
  the next FramebufferUpdate that carries pixels. It also sends one the first
  time SetEncodings lists it, which tells the client the server supports it.
- The client keeps reading pixels in the old format until the mark, and in the
  new format after it. Several pending changes are applied in order, one per
  mark.
- A client that has never received a mark switches formats right away, as
  before.

Frozen vector: `frozen_format_mark_vector` (openvnc-rfb).
