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
