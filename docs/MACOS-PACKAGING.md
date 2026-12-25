# Generic macOS App Packaging, Installers & Self-Updater

The macOS packaging, installer verification, CI workflow, and in-app updater in this repository are manifest-driven and self-contained so other projects (Rust, Swift, Go, C++, etc.) can adopt them with minimal boilerplate.

## Components

| File | Purpose |
| --- | --- |
| [`installer/macos.json`](../installer/macos.json) | Declarative project manifest (bundle metadata, Info.plist keys, icon source/generator, licenses, optional bundled helpers, DMG/PKG options). |
| [`scripts/package-macos.py`](../scripts/package-macos.py) | Stdlib-only Python packager. Produces `.app`, `.zip` (`ditto`), `.dmg` (`hdiutil`), `.pkg` (`pkgbuild` + `productbuild`), and `SHA256SUMS.txt`. Supports ad-hoc signing, Developer ID signing (`--options runtime --timestamp`), and Apple notarization + stapling. |
| [`scripts/test-macos-installer.py`](../scripts/test-macos-installer.py) | CI/sandbox lifecycle verifier: validates `SHA256SUMS.txt`, bundle metadata & `codesign --verify --strict --deep`, `.dmg` mount & `/Applications` symlink, `.zip` extraction, `.pkg` expansion, binary parity across formats, and clean uninstall. |
| [`.github/workflows/macos-package.yml`](../.github/workflows/macos-package.yml) | Reusable GitHub Actions `workflow_call` pipeline supporting Cargo or custom build commands, optional Homebrew dependencies, optional Apple Developer ID signing & notarization, installer tests, and artifact upload. |
| [`crates/remora-update`](../crates/remora-update/src/lib.rs) | Cross-platform (Windows + macOS) GitHub Releases updater driven by `remora_update::Config`. |

## Adopting in another repository

### 1. Copy the scripts and write `installer/macos.json`

Copy `scripts/package-macos.py` and `scripts/test-macos-installer.py` into your repository and add `installer/macos.json`:

```json
{
  "app_name": "MyApp",
  "display_name": "MyApp",
  "binary_name": "myapp",
  "archive_prefix": "myapp",
  "bundle_id": "dev.renner.myapp",
  "min_macos": "14.0",
  "cargo_package": "myapp",
  "version_args": ["--version"],
  "version_output_template": "MyApp {version}",
  "formats": ["app", "zip", "dmg", "pkg"],
  "icon": {
    "name": "MyApp",
    "png": "assets/icon-1024.png"
  },
  "licenses": {
    "files": ["LICENSE-MIT", "LICENSE-APACHE"]
  },
  "info_plist": {
    "NSHighResolutionCapable": true
  }
}
```

- **Non-Rust projects:** omit `cargo_package`, pass `--binary path/to/binary --version 1.2.3` (or `build_command` + `binary_path` + `version` in the workflow).
- **Universal binaries:** pass `--binary-arm64 ... --binary-x64 ...` and `package-macos.py` combines them with `lipo`.
- **Icons:** provide one of `icon.icns` (prebuilt `.icns`), `icon.png` (resized via `sips` + `iconutil`), or `icon.generator` (custom command template).
- **Bundled CLI helpers:** list them under `extra_binaries` with `forbid_non_system_dylibs: true` to enforce self-contained binaries with no `/opt/homebrew` or `/usr/local` dylib references.

### 2. Wire up GitHub Actions

Call the reusable workflow directly from your CI or release workflow (or copy `.github/workflows/macos-package.yml` locally):

```yaml
jobs:
  macos:
    uses: rennerdo30/rdp-rs/.github/workflows/macos-package.yml@main
    with:
      config: installer/macos.json
      arch: arm64
      formats: app,zip,dmg,pkg
      artifact_name: myapp-macos-arm64
    secrets: inherit
```

#### Optional Apple signing & notarization secrets

When no Apple secrets are set, the workflow automatically falls back to ad-hoc signing (`codesign --sign -`). To enable Developer ID signing and Apple notarization, configure these repository or environment secrets:

- `APPLE_CERTIFICATE_P12` — base64-encoded Developer ID Application `.p12`
- `APPLE_CERTIFICATE_PASSWORD` — password for the `.p12`
- `APPLE_SIGNING_IDENTITY` — e.g. `Developer ID Application: Name (TEAMID)`
- `APPLE_INSTALLER_CERTIFICATE_P12`, `APPLE_INSTALLER_CERTIFICATE_PASSWORD`, `APPLE_INSTALLER_SIGNING_IDENTITY` — optional Developer ID Installer cert for `.pkg`
- `APPLE_ID`, `APPLE_APP_PASSWORD`, `APPLE_TEAM_ID` — enables `xcrun notarytool submit --wait` and `xcrun stapler staple`

### 3. Enable in-app updates on Windows and macOS

Configure `remora_update::Config` with your repository and bundle details:

```rust
let cfg = remora_update::Config {
    repo: "owner/myapp".into(),
    product: "MyApp".into(),
    asset_prefix: "myapp".into(),
    executable: "myapp".into(),
    data_dir_name: "myapp".into(),
    bundle_name: "MyApp.app".into(),
    bundle_id: "dev.renner.myapp".into(),
};
```

Publish `<prefix>-<version>-macos-arm64.zip` (and/or `-macos-x64.zip`, `-macos-universal.zip`) alongside `SHA256SUMS.txt` on GitHub Releases. Any copy installed in `/Applications/MyApp.app` or `~/Applications/MyApp.app` can then check, verify SHA-256 + bundle ID + `codesign`, atomically swap the `.app` bundle after exit (with rollback on error), and relaunch via `open`.

### 4. Local packaging & sandbox verification

```sh
python3 scripts/package-macos.py --config installer/macos.json
python3 scripts/test-macos-installer.py \
  --config installer/macos.json \
  --dist artifacts/macos \
  --version 1.0.1 \
  --arch arm64 \
  --sandbox-dir /tmp/macos-installer-sandbox
```
