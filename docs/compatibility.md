# Compatibility matrix

| Product | RFB | Status |
|---|---|---|
| TigerVNC (Xvnc, Linux) | 3.3 / 3.7 / 3.8 | Manually verified (see below); steps of the `interop-tigervnc` CI job run on Ubuntu 24.04 (container) |
| TightVNC (Xtightvnc 1.3, Linux) | 3.3 / 3.7 / 3.8 | Verified: image, auth, keyboard/mouse through the GUI; `interop-tightvnc` CI job |
| TightVNC 2.x (Windows) | 3.8 | Connects, `info` and screenshot; the image came out black (see caveat) |
| openvnc-server (reference) | 3.8 | Verified: TigerVNC vncviewer at 30 FPS; `interop-reference` CI job |
| RealVNC | 3.8 | later |
| x11vnc | 3.8 | planned |
| macOS Screen Sharing | 3.889 | planned |

## Manual tests against real servers (v0.1)

**TigerVNC** (Xvnc in a Podman container, Debian):

- RFB 3.8: None and VNC Auth work; a wrong password is rejected with the reason sent by the server. The server chose ZRLE.
- RFB 3.3 and 3.7: forced by a proxy that rewrites the real server's banner. None and VNC Auth work and a wrong password is rejected.
- Image: the capture matches the server's screen.
- Input:
  - Keyboard: `openvnc type --at X,Y` typed `Ola, OpenVNC! 123 @#$%&*()[]{}~^` + Return into an xterm, with the correct text.
  - Mouse: in the desktop client, clicks and movement reach the server.
- Reconnection: with the server taken down and recreated during the session, the desktop client logs `session lost retrying=true` and returns to `session established` in about 3.6 s, with no crash. Closing the window shuts down cleanly.

**TightVNC 1.3** (Debian's `tightvncserver`, in a container):

- Native RFB 3.8; 3.3 and 3.7 through the banner proxy. In all of them, None and VNC Auth work and a wrong password is rejected. The server chose Hextile.
- Correct image, including the X stippled background.
- The `interop-tightvnc` job was run locally on Ubuntu 24.04 and passed.

**GUI input, end to end** (Linux desktop client under Xvfb, with xdotool typing into the OpenVNC window):

- Against TightVNC and TigerVNC, `Via GUI: Xyz 42 #&*{}`, Return and Ctrl+U reached the remote xterm correctly.
- Ctrl+U erased the line, which confirms that modifiers work.
- The local rendering matches the server's capture.
- On Windows 11, with synthetic system input (SendInput/SendKeys) into the OpenVNC window, `WinTeste 42 #&` + Enter reached the TigerVNC xterm correctly.

**Fuzzing:** the `fuzz-build` job steps ran with nightly and cargo-fuzz 0.13.2. No crashes in 60 s per target (`rfb_feed`: 977 thousand executions; `codecs`: 1.88 million).

**TightVNC 2.x** (Windows, RFB 3.8, auth None):

- `info` and screenshot (4480x1440) work; the server chose Hextile.
- Caveat: the image came out entirely black. An independent Raw client received the same black, so it is the server that sends it this way (session/capture), not a decoding error.
- TightVNC refuses loopback connections by default; use the LAN IP.
- Viewing your own desktop creates a feedback loop and is no good for measuring idleness.

## Desktop client metrics (Windows 11, TigerVNC 1024x768, nearly static screen)

| Metric | v0.1 target | Measured (glow renderer, default) |
|---|---|---|
| Startup to session established | ≤ 2 s | 0.33 s (window at ~0.7 s) |
| Idle RAM | ≤ 100 MB | 98-105 MB working set / ~110 MB private. Accepted: ~62 MB belong to the AMD OpenGL driver (`atio6axx.dll`); without a session, 87 MB WS |
| CPU with a static screen | ~0% | 0-31 ms of CPU in 10 s (with `xclock` running) |

With `OPENVNC_RENDERER=wgpu` (Vulkan) usage rises to about 360 MB, almost all from the driver. That is why glow is the default.

## Client encodings (v0.2)

- Raw, CopyRect, Hextile, ZRLE.
- Tight: fill, basic with copy/palette/gradient filters. **JPEG is not supported** and therefore is not advertised (no `-32..-23`). Xvnc was verified with Tight.
- Pseudo-encodings: Cursor (-239), DesktopSize (-223) and ExtendedDesktopSize (-308). Resizing via `xrandr` on Xvnc was verified.

## VeNCrypt (v0.3)

| Server | Subtype | Result |
|---|---|---|
| TigerVNC Xvnc (container) | X509Vnc | ok: TLS 1.3 with pin, wrong password refused, wrong pin refused, no TLS refused, 320x200 screenshot |
| openvnc-server | X509Plain (pairing), X509Vnc | ok, including revoked device refused |
