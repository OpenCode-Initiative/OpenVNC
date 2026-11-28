# Custom renderer for the desktop client (future work)

Status: **planned**. Decided when closing v0.1, which was accepted with idle RAM above the target.

## Motivation

The v0.1 criterion is idle RAM ≤ 100 MB. On Windows 11 (AMD Radeon 740M GPU, glow renderer), these were the measurements:

| Situation | Private | Working set |
|---|---|---|
| Window open, no session | ~96 MB | ~87 MB |
| Active session, without sending the image to the texture (test) | ~102 MB | ~95 MB |
| Active session, normal (TigerVNC 1024x768) | 98-111 MB | 98-105 MB |

Where the memory goes:

- **AMD OpenGL driver (`atio6axx.dll`):** about 62 MB for the DLL image alone, plus internal heaps. The OpenVNC executable takes ~10 MB.
- **Framebuffer texture:** a 3 MB image (1024x768 RGBA) costs 5-10 MB private, because the driver keeps copies in system memory.
- **Variation:** the measurement is bimodal (~98 MB or ~107 MB) across identical runs, which points to driver allocation.

What has already been tried, with no gain:

- `wgpu`: Vulkan ~360 MB; DirectX 12 ~548 MB private.
- `NvOptimusEnablement`: the AMD driver is still loaded, because the window is on the iGPU's monitor.
- `with_drag_and_drop(false)`: no measurable difference.

Conclusion: with egui + OpenGL, the target falls within the driver's variation. The application code takes ~15-25 MB.

## Proposal

Separate "drawing the remote framebuffer" from "drawing the UI":

1. **Remote framebuffer without GPU.**
   - Windows: `StretchDIBits`/`SetDIBitsToDevice` (GDI) straight from the already decoded BGRA buffer, only on the damage rectangles. Alternative: Direct2D with `ID2D1Bitmap` (partial `CopyFromMemory`).
   - Linux X11: `XShmPutImage` (MIT-SHM).
   - Wayland: `wl_shm` buffer with `damage_buffer`.
   - macOS: `CGImage`/`CALayer.contents` with `IOSurface`.
2. **Native pixel format.** The decoder writes straight to BGRA (Windows/X11), with no conversion to RGBA and no copy to `ColorImage`. This removes the extra per-frame copy in `sync_texture`.
3. **Lightweight UI.**
   - Toolbar and dialogs (connect, password, scale) with native controls or drawn with GDI.
   - Another option: open egui only on the screens without a session (connection), which already sit at ~96 MB today. With no GL context during the session, that memory goes away.
4. **Window with plain `winit`** (or `windows-rs`), keeping:
   - the keyboard translation from `clients/desktop/src/input.rs`, to be adapted from `egui::Event` to winit events;
   - the pointer, Fit/Native scaling and focus/`release_all`.
5. **Scaling:** GDI `SetStretchBltMode(HALFTONE)` for Fit; 1:1 with no scaling in Native mode.

## Architecture

- New trait in `clients/desktop`: `trait Presenter { fn resize(..); fn present(&mut self, fb: &Framebuffer, damage: &[Rect]); }`, with `GdiPresenter`, `X11ShmPresenter` etc. `openvnc-client` does not change: it still exposes `frame()` with `fb`, `damage` and `generation`.
- Selection feature/flag: `OPENVNC_RENDERER=native|glow|wgpu`. The default becomes `native` once it is stable; glow stays as the fallback.

## Acceptance criteria

- Windows, 1024x768, active session and static screen: private ≤ 60 MB and working set ≤ 60 MB, over 5 consecutive runs with no bimodal variation.
- CPU with a static screen ~0%, no redraw without damage.
- No regression in the keyboard tests (`input.rs`) or in the GUI E2E (Xvfb + xdotool; Windows with SendInput).
- The same numbers on Linux X11 (Xvfb) measured in CI.

## Where it fits in the plan

Phase 2 (v0.2, "graphics optimization"), together with adaptive FPS and the RAM benchmarks. See `PLAN.md`.
