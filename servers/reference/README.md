# openvnc-host (reference)

RFB 3.8 server with VNC Auth, Raw/Hextile/ZRLE/CopyRect, dirty rects in 64x64 tiles, scroll detection and multiple clients sharing the capture.

```sh
OPENVNC_PASSWORD=secret openvnc-host --listen 127.0.0.1:5900 --capture test-pattern
openvnc-host -c server.toml     # see --help
```

The defaults are safe: it listens on loopback only and requires a password. Without a password, it only runs with an explicit `allow_no_auth = true`. Available captures: `test-pattern` and `x11` (Linux, `$DISPLAY`).

## TLS, pairing and auditing (v0.3)

```sh
openvnc-host fingerprint                 # generates the self-signed certificate and shows the SHA-256
openvnc-host pair add notebook           # shows id and token (only once)
openvnc-host pair list
openvnc-host pair revoke dev-xxxxxxxxxxxx
openvnc-host --require-tls --pairing     # VeNCrypt only; paired devices
```

On the client: `echo $TOKEN | openvnc info host --pin $SHA256 --user dev-... --password-stdin`.
`--tls` offers VeNCrypt alongside the cleartext types; `--require-tls` offers VeNCrypt only. The state (certificate, `devices`, `audit.log`) lives in `--state-dir` (default `OPENVNC_SERVER_DIR`, `%APPDATA%/openvnc-host` or `~/.local/share/openvnc-host`).
