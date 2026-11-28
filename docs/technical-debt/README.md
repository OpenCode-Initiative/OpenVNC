# Technical debt

Single registry of technical debt, test gaps, pending features and known bugs in OpenVNC. `PLAN.md` says what to do in each phase; this folder says what was left owed.

## Structure

```
docs/technical-debt/
  README.md                  this file: conventions and index
  _TEMPLATE.md               template for new items
  <component>/TD-NNN-<slug>.md
```

Components: `server`, `platform` (capture and input per OS), `client` (desktop, CLI, client codecs), `transport`, `protocol` (native protocol and FFI), `ci`, `interop`.

## Rules

1. **One file per item.** Name `TD-NNN-<slug>.md`, with `NNN` a global sequence (never reused) and the slug in kebab-case without accents.
2. **Copy `_TEMPLATE.md`** and fill in the whole YAML header.
3. **Fields:**
   - `type`: `tech-debt` (a stopgap that needs to be redone), `test-gap` (exists, but with no evidence that it works), `pending-feature` (planned and not done), `known-bug`.
   - `priority`: `P0` blocks a release or acceptance; `P1` affects real usage or security; `P2` performance or maintenance; `P3` improvement.
   - `status`: `open`, `in-progress`, `resolved`, `discarded`.
4. **Verifiable completion criteria.** Each item has objective checkboxes. Only mark `resolved` with all of them checked and with the evidence (commit, PR, CI job or measurement) in the History.
5. **Do not delete resolved items.** Change the status, update `updated-on` and record it in the History. `discarded` requires the reason.
6. **Keep the index below** in sync when creating an item or changing its status.
7. When a phase closes, every "left for later" or "with caveats" in `PLAN.md` becomes an item here.

## Index

| ID | Title | Component | Type | Priority | Status | Target phase |
|---|---|---|---|---|---|---|
| [TD-001](ci/TD-001-interop-jobs-never-ran-on-github.md) | Interop jobs never ran on GitHub Actions | ci | test-gap | P0 | resolved | v0.3 |
| [TD-002](platform/TD-002-macos-screencapturekit.md) | macOS uses the deprecated CGDisplayCreateImage and never ran on a Mac | platform | tech-debt | P1 | in-progress | v0.4 |
| [TD-003](platform/TD-003-wayland-portal-real-frames.md) | Wayland: portal with real frames and RemoteDesktop input not tested | platform | test-gap | P1 | open | v0.4 |
| [TD-006](client/TD-006-desktop-ui-tls.md) | Desktop client without a UI for TLS (pin, TOFU, user/device) | client | pending-feature | P1 | resolved | v0.4 |
| [TD-010](protocol/TD-010-native-protocol-and-ffi-skeletons.md) | openvnc-protocol and openvnc-ffi are empty skeletons | protocol | pending-feature | P1 | resolved | v0.4 |
| [TD-004](platform/TD-004-x11-mit-shm-damage.md) | X11 captures the entire frame with GetImage | platform | tech-debt | P2 | resolved | v0.4 |
| [TD-011](protocol/TD-011-video-h264-av1.md) | Native protocol without a video codec for motion regions | protocol | pending-feature | P2 | resolved | v0.4 |
| [TD-005](transport/TD-005-quic-not-integrated.md) | QUIC is not wired to the server or the client and was not measured on a real network | transport | pending-feature | P2 | resolved | v0.4 |
| [TD-008](client/TD-008-custom-renderer-backends.md) | Custom renderer without native backends per OS | client | tech-debt | P2 | resolved | v0.4 |
| [TD-007](client/TD-007-tight-jpeg.md) | Tight without JPEG in the client | client | pending-feature | P3 | resolved | v0.4 |
| [TD-009](interop/TD-009-tightvnc-black-image.md) | TightVNC 2.x on Windows delivers a black image | interop | known-bug | P3 | open | v1.0 |

Index sorted by priority. Next free ID: **TD-012**.
