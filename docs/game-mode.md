# Game mode (beta)

Games that capture the mouse expect relative movement. Without game mode the
viewer sends screen positions, and the camera jumps or does not move.

## Turning it on

On the computer being played: OpenVNC Config, "Turn on game mode (beta)" (or
`setup --game-mode true`). After the warning, the server restarts, which ends
every open connection. It stays on until turned off. Expect **much more network
use**; use a fast local network.

## What it does

- Every session gets full colors, the desktop as it is, and a capture of up to
  60 frames per second that does not slow down while the screen is still. The
  quality setting is ignored.
- One frame may travel ahead of the viewer's request, to reduce delay.
- The mouse moves relatively and keys stay held while you hold them.
- Everything still pressed is released when the session ends.
- The host must run on Windows and allow control (not view only). Other VNC
  servers and clients are not affected.

## Using it

- **Detection:** when a full screen Direct3D program, or a full screen window
  that hides or confines the cursor, has the focus, the app offers to turn game
  mode on. It never turns on by itself.
- **Computer:** "Game mode (beta)" in the top bar. `Ctrl+Alt+G`, or switching to
  another window, gives the mouse back.
- **Phone:** "Game mode (beta)" in the menu. Left side: movement (W, A, S, D). Right
  side: drag to look. Buttons: fire, aim, jump, Shift, Ctrl, E, R, F, Esc.

## Limits

- Some online games forbid simulated input, ignore it or ban the account.
  OpenVNC does not try to hide it.
- A game running as administrator may refuse input from a host that is not.
- Video is still the regular screen protocol, without hardware encoding. 60 frames per second is the target, not a guarantee: large screens
  with a lot of movement are limited by the processor and the network.
- Sound is a separate option ("Share this computer's sound").
- The pointer speed setting of Windows also applies to the relative movement.
