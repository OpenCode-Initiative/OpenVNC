# Verifying downloads

OpenVNC is an OpenCode Initiative project, developed and signed by
**Ferrazio**. Every release on GitHub can be checked in three independent ways.

| File | Signature | Signer |
|---|---|---|
| `SHA256SUMS.txt` (covers every file) | OpenPGP, `SHA256SUMS.txt.asc` | `Ferrazio <contact@ferrazio.com>` |
| Every file | GitHub build provenance attestation (Sigstore) | the `release.yml` workflow of this repository |
| Android `.apk` / `.aab` | APK signature | `CN=Ferrazio, O=Ferrazio, C=BR` |
| Windows `.exe` | none yet (Authenticode planned) | — |
| macOS `.dmg` | ad-hoc only (Developer ID and notarization planned) | — |

The expected identities are kept in
[`packaging/keys/expected.env`](../packaging/keys/expected.env); the release
workflow refuses to publish anything signed differently.

## 1. OpenPGP signature of the checksums

Key: `Ferrazio <contact@ferrazio.com>`
Fingerprint: `643C E81B AAFE 269B 5B33  5A2C 5C12 9554 8095 FA24`

```sh
# once: import the public key from the repository
curl -sSfL https://raw.githubusercontent.com/OpenCode-Initiative/OpenVNC/main/packaging/keys/ferrazio-release.asc | gpg --import

# for each release, in the folder with the downloaded files
gpg --verify SHA256SUMS.txt.asc SHA256SUMS.txt
sha256sum --check --ignore-missing SHA256SUMS.txt
```

`gpg` must report `Good signature from "Ferrazio <contact@ferrazio.com>"`
with the fingerprint above, and `sha256sum` must print `OK` for your file.
On Windows, use Gpg4win and `Get-FileHash <file> -Algorithm SHA256`; on macOS,
GPG Suite or Homebrew `gnupg` and `shasum -a 256 -c`.

## 2. GitHub build provenance

Proves that the file was built by this repository's release workflow from a
specific commit, without relying on any key we hold:

```sh
gh attestation verify OpenVNC-<version>-<os>-<arch>.<ext> -R OpenCode-Initiative/OpenVNC
```

## 3. Android

```sh
apksigner verify --print-certs OpenVNC-<version>-android-universal.apk
```

The certificate must be `CN=Ferrazio, O=Ferrazio, C=BR` with SHA-256
`f920d809c304c144cdb257606fe1624655659db0ff9cadcb0dcfbb8c1a5334be`.
Android also refuses to update an installed app with a differently signed one.

## Windows and macOS

The Windows installers are not Authenticode-signed yet, so SmartScreen shows
"unknown publisher", and the macOS image is not notarized, so Gatekeeper asks
for confirmation (right-click > Open). Until those signatures are added, use
the checksum and provenance checks above.

## Reporting

If a check fails, do not install the file and report it as described in
[SECURITY.md](../SECURITY.md).
