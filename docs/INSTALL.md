# Installing Remora

Download from [Releases](https://github.com/rennerdo30/rdp-rs/releases).

## Windows

- **Setup:** run `remora-<version>-setup.exe`.
  - Choose **Remora** (the app), the **Server helper** (on the computer you connect to: file transfer, links on your PC, better graphics settings), or both. The helper is preselected too on a Windows Server or inside a remote session. It is set up for your user (its scheduled task and the Send To shortcut) and started.
  - It installs per user to `%LOCALAPPDATA%\Programs\Remora` without admin rights, and adds a Start menu entry and an Installed apps entry.
  - It does not change PATH or file types.
  - The installed copy updates itself.
  - **Coming from rdpc** (Remora's old name, 0.1.0-beta.1): rdpc updates itself to Remora, or run the Remora setup. It removes rdpc's program folder (`%LOCALAPPDATA%\Programs\rdpc`), Start menu shortcut and Installed apps entry; saved connections and settings stay.
- **Silent install:** `remora-<version>-setup.exe /S`, with `/COMPONENTS=helper` (only the server helper) or `/COMPONENTS=app,helper` (both). Updates keep what is installed.
- **Portable:** unpack `remora-<version>-windows-x64.zip` anywhere and run `remora.exe`. A portable copy does not look for updates; new versions are on the releases page.
- **With Cargo:** `cargo install remora-client --locked` builds Remora from [crates.io](https://crates.io/crates/remora-client) and puts `remora.exe` in `%USERPROFILE%\.cargo\bin`. It needs Rust 1.100 or newer with the MSVC build tools. Like the portable zip it does not look for updates and adds no Start menu entry; run the command again to update, and `cargo uninstall remora-client` to remove it. Prereleases need `--version`, while stable releases install directly.
- **Uninstall:** Settings → Apps → Installed apps → Remora, or `"%LOCALAPPDATA%\Programs\Remora\uninstall.exe" /S`. Your saved connections in `%APPDATA%\rdp-rs` stay.

Builds are not signed yet, so SmartScreen warns on the first run (More info → Run anyway).

**SSH connections** use Windows' own OpenSSH client (`ssh.exe`). Windows 10 and 11 include it; if it is missing, add **OpenSSH Client** under Settings → System → Optional features. RDP through an SSH jump host needs nothing extra.

The command line modes work from the installed copy too, for example `"%LOCALAPPDATA%\Programs\Remora\remora.exe" 192.168.1.20 -u DOMAIN\user` (see the [README](../README.md#build-and-run)).

## macOS

Download from [Releases](https://github.com/rennerdo30/rdp-rs/releases) (macOS 14 or newer, Apple Silicon):

- **Disk image (recommended):** open `remora-<version>-macos-arm64.dmg` and drag `Remora.app` into `Applications` (or `~/Applications` for a per-user install).
- **Installer package:** run `remora-<version>-macos-arm64.pkg` to install for your user (`~/Applications`) or for all users (`/Applications`).
- **Portable archive:** unpack `remora-<version>-macos-arm64.zip` and move `Remora.app` into `/Applications` or `~/Applications`.
- **In-app updates:** copies installed in `/Applications/Remora.app` or `~/Applications/Remora.app` check GitHub Releases daily (or via **Settings → Updates → Check now**), verify `SHA256SUMS.txt`, bundle ID and code signature, swap the bundle atomically on exit and relaunch. Copies run outside Applications only link to the releases page.
- **Building from source:** with the pinned Rust toolchain, Xcode Command Line Tools and MuPDF’s `mutool` (`brew install mupdf-tools`):

```sh
python3 scripts/package-macos.py
ditto artifacts/macos/Remora.app /Applications/Remora.app
```

`scripts/package-macos.py` reads [`installer/macos.json`](../installer/macos.json) and produces `Remora.app`, `.zip`, `.dmg`, `.pkg` and `SHA256SUMS.txt` under `artifacts/macos/`. It bundles the standalone MuPDF XPS converter and its license; no Homebrew installation is needed on the destination Mac. Unsigned/ad-hoc builds are not notarized yet (unless Apple Developer ID secrets are configured in CI), so macOS Gatekeeper may ask you to allow the app on first launch. See [MACOS-PACKAGING.md](MACOS-PACKAGING.md) for signing, notarization and adapting the packaging pipeline to other projects.

The Mac client includes:

- VideoToolbox H.264 decoding for AVC420/AVC444, plus the software graphics codecs and helper picture stream.
- AudioToolbox sound output, AAC/MP3 decoding, microphone capture and per-session volume/device selection.
- AVFoundation camera capture (NV12) and H.264/AAC MP4 recording.
- Native file/folder dialogs, Retina-aware monitor discovery, multi-monitor sessions and RemoteApp ownership/window regions.
- Native text/image/file clipboard sharing. Remote clipboard data is fetched when you paste, and downloaded files receive the macOS quarantine attribute.
- CUPS printing, including Easy Print XPS-to-PDF conversion, PC/SC smart-card redirection and `/dev/cu.*` serial devices mapped to COM1, COM2, etc. Unsupported device-specific Windows IOCTLs return an explicit unsupported status; Mac hardware does not expose Windows parallel-port drivers.
- System certificate trust, Kerberos through GSS (a cached ticket or explicit domain credentials), Keychain protection for remembered vault/link keys and native keyboard-layout/scan-code handling.

Camera and microphone access follow macOS privacy permissions and open only after sharing is enabled and requested by the server. Sending system keyboard shortcuts to a remote session requires Accessibility permission; normal input does not. Kerberos requires the network’s realm/service-principal configuration. Hardware-dependent integrations require a matching device and remote server for live validation.

Connections currently live in `~/rdp-rs`; recordings default to `~/Movies/Remora`. SSH connections open the system SSH client in Terminal. Windows WTS session enumeration/shadow invitation RPC, DPAPI-encrypted imports and Windows-only driver IOCTLs remain Windows-specific; an existing desktop-sharing invitation can still be opened. The compositor still uses softbuffer; VideoToolbox handles compressed video decoding.

## Linux

There are no packages yet. The `rdp` protocol library builds from source (`cargo build -p rdp-proto`).

## Verifying a download

`SHA256SUMS.txt` in each release lists every package:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing          # Linux
shasum -a 256 -c SHA256SUMS.txt --ignore-missing      # macOS
```

On Windows, compare it with `Get-FileHash .\remora-<version>-setup.exe`.
