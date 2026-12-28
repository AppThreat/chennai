# Signing the macOS application

This page is for maintainers. `scripts/package_gui.py` builds `chennai.app` and the disk image. Without a certificate
the signature is ad hoc and nothing is notarized, so macOS blocks a downloaded copy until the person allows it.

## Build it on a Mac

Build the three programs, then pack them. The engine has to be the native image (`bash ci/native-image.sh`), not the
script of `sbt stage`.

```bash
cargo build --release --manifest-path tui/Cargo.toml
cargo build --release --manifest-path gui/Cargo.toml --target aarch64-apple-darwin
python3 -I scripts/package_gui.py --target aarch64-apple-darwin --name chennai-darwin-arm64 \
  --cli tui/target/release/chennai --engine engine/target/graalvm-native-image/chennai-engine --image
```

It writes `chennai-darwin-arm64.tar.gz`, `chennai-darwin-arm64.dmg` and the checksum of each into the current folder.
`--no-archive` leaves out the archive. The script needs `codesign`, `hdiutil`, `iconutil`, `lipo` and `vtool`.

`LSMinimumSystemVersion` is the highest minimum of the programs inside. The native engine takes that of the Mac that
built it, so an image built on macOS 15 asks for macOS 15.

The image is compressed with `hdiutil`. The files in it carry the time of the last commit, or `SOURCE_DATE_EPOCH`, but
two images of the same files are not identical byte for byte.

## Once: the certificate

You need a Developer ID Application certificate. Only the Account Holder of the developer account can make one.

1. In Keychain Access, choose Certificate Assistant > Request a Certificate from a Certificate Authority, and "Saved to
   disk".
2. In the developer account, open Certificates, press `+`, choose Developer ID Application, and choose the G2 sub-CA.
   The older sub-CA expires on 2027-02-01. Upload the request and download the certificate.
3. Open the downloaded file, so that it is in the login keychain beside its private key.
4. `security find-identity -v -p codesigning` shows the name of the identity, `Developer ID Application: NAME (TEAM)`.

## Once: the key for notarization

Notarization needs a team API key from App Store Connect. An individual key does not work. The `.p8` file can be
downloaded only once. Note the key ID and the issuer ID.

To notarize from your own Mac, store the key in your keychain under a name, then give that name:

```bash
xcrun notarytool store-credentials chennai --key AuthKey_ID.p8 --key-id ID --issuer ISSUER
python3 -I scripts/package_gui.py ... --image \
  --identity "Developer ID Application: NAME (TEAM)" --notarize --keychain-profile chennai
```

With `--identity` each program is signed from the inside out with the hardened runtime and a secure timestamp, then the
bundle and the image. The window gets one entitlement, `com.apple.security.automation.apple-events`
(`gui/macos/chennai-gui.entitlements`), without which macOS refuses to let it tell Ghostty anything. The engine needs
none. With `--notarize` the app is sent to Apple, the ticket is stapled to it, and the same is done for the image. A
refusal prints the log of Apple and the script fails. An archive cannot be stapled, but the app inside it is.

## Once: the secrets of the release

Export the identity from Keychain Access (the certificate together with its key) as `certificate.p12` with a password.
Then set the secrets from files or from the prompt of `gh`, so that none is typed on a command line. Put them in the
environment `macos-signing`, and restrict that environment to tags `v*` in the settings of the repository. A pull
request can change the workflow file, so only that restriction keeps a pull request away from the secrets. Do not also
keep them as secrets of the repository.

```bash
base64 -i certificate.p12 -o certificate.p12.b64
gh secret set MACOS_CERTIFICATE_P12 --env macos-signing < certificate.p12.b64
gh secret set MACOS_CERTIFICATE_PASSWORD --env macos-signing
gh secret set MACOS_SIGN_IDENTITY --env macos-signing
gh secret set APPLE_API_KEY_P8 --env macos-signing < AuthKey_ID.p8
gh secret set APPLE_API_KEY_ID --env macos-signing
gh secret set APPLE_API_ISSUER --env macos-signing
```

Delete the `.p12` and its base64 copy afterwards, and keep the `.p8` somewhere safe.

The job `macos-app` of the release signs for a tag only. It puts the identity into a keychain of its own
(`scripts/signing_keychain.py`), and removes that keychain and the key when it ends, also after a failure, because the
runner is a Mac that is kept and also builds pull requests. With the certificate secrets missing the image is built
unsigned and the log says so. With only the notarization secrets missing it is signed and not notarized.

## Renewing and leaks

A certificate of the G2 sub-CA is valid for one year. Apps that were signed with it go on working after it expires.
Before then, make a new request and certificate as above and replace `MACOS_CERTIFICATE_P12`,
`MACOS_CERTIFICATE_PASSWORD` and `MACOS_SIGN_IDENTITY`.

When a key leaks:

- For the API key, revoke it in App Store Connect, make a new team key and replace the three `APPLE_API` secrets.
- For the private key of the certificate, have the certificate revoked through Apple. Ask Apple what becomes of
  releases that were signed with it before revoking. Then make a new certificate and replace the three `MACOS` secrets.
