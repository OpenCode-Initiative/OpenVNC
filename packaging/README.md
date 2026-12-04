# Publishing

Everything goes to `dist/`. The version comes from the `VERSION` file at the root.

```
make all        # Windows + Linux + macOS (+ Android/iOS when they exist)
make release    # requires a clean tree: creates the vVERSION tag, pushes, runs make all and publishes dist/ on GitHub
make linux      # a single platform (windows, linux, macos, android, ios)
```

| Platform | Output | Built on | Requirements |
|---|---|---|---|
| Windows | `OpenVNC-Host-and-Viewer-X-windows-x64.exe`, `OpenVNC-Central-Server-X-windows-x64.exe` | local | Rust MSVC, Inno Setup 6 |
| Linux x86_64 | `OpenVNC-Host-and-Viewer-X-linux-x86_64.tar.gz` / `.AppImage`, `OpenVNC-Host-and-Viewer-X-linux-amd64.deb`, same for `OpenVNC-Central-Server` | local container | podman or docker |
| macOS x86_64 | `OpenVNC-Host-and-Viewer-X-macos-x86_64.dmg` | remote Mac over SSH | `packaging/macos/remote.env` (see `.example`), SSH key authorized on the Mac, Rust on the Mac |
| Android | `OpenVNC-X-android.apk` | local | client `clients/android` (to do), NDK, `cargo-apk` |
| iOS | `OpenVNC-X-ios.ipa` | remote Mac | client `clients/ios` (to do), full Xcode, Apple Developer account |

Android and iOS are skipped with a warning while the mobile clients do not exist.
