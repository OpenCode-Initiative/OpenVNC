# Security advisories

Protocols are never removed ([ADR 0001](../adr/0001-protocol-compatibility.md)).
The ones with a known security risk are listed here, and the app warns when a
connection uses one.

| Advisory | Risk |
|---|---|
| [OVSA-0001](OVSA-0001.md) | Legacy VNC Authentication (DES) |
| [OVSA-0002](OVSA-0002.md) | Connection without encryption |
| [OVSA-0003](OVSA-0003.md) | Host before 1.0.1 captures the screen while idle (deprecated) |

## Adding an advisory

1. Create `OVSA-NNNN.md` with: what is affected, why it is unsafe, how to tell,
   what to do and how to update.
2. Add it to `core/crates/openvnc-client/src/advisory.rs`.
3. Add it to the table above. Numbers and file names never change: released
   apps link to them.
