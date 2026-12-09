# Publishing

Everything goes to `dist/`. The version comes from the `VERSION` file at the root.

```
make all        # Windows + Linux + macOS (+ Android/iOS when they exist)
make release    # requires a clean tree: creates the vVERSION tag, pushes, runs make all and publishes dist/ on GitHub
make linux      # a single platform (windows, linux, macos, android, ios)
```

Package names: `OpenVNC-<version>-<os>-<arch>.<ext>` (viewer, host and config) and
`OpenVNC-CentralServer-<version>-<os>-<arch>.<ext>` (corporate gateway: Active
Directory, centralized access and permissions). `<arch>` is `x86_64`, `arm64` or
`universal`, detected from the build machine by `packaging/arch.sh` (override
with `PKG_ARCH`).

| Platform | Output | Built on | Requirements |
|---|---|---|---|
| Windows | `OpenVNC-X-windows-<arch>.exe`, `OpenVNC-CentralServer-X-windows-<arch>.exe` | local | Rust MSVC, Inno Setup 6 |
| Linux | `OpenVNC-X-linux-<arch>.tar.gz` / `.deb` / `.AppImage`, same for `OpenVNC-CentralServer` | local container | podman or docker |
| macOS | `OpenVNC-X-macos-universal.dmg` (CI), `OpenVNC-X-macos-<arch>.dmg` (single architecture), `OpenVNC-CentralServer-X-macos-universal.dmg` | remote Mac over SSH or CI | `packaging/macos/remote.env` (see `.example`), SSH key authorized on the Mac, Rust on the Mac |
| Android | `OpenVNC-X-android-universal.apk` (`.aab` for Google Play) | local | NDK, `cargo-apk` |
| iOS | `OpenVNC-X-ios-arm64.ipa` | remote Mac | client `clients/ios` (to do), full Xcode, Apple Developer account |

iOS is skipped with a warning while the iOS client does not exist.
