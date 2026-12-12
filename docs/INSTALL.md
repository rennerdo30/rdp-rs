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

## macOS (preview)

Build on a Mac with the pinned Rust toolchain and Xcode Command Line Tools:

```sh
python3 scripts/package-macos.py
cp -R artifacts/Remora.app /Applications/
```

The script builds a native app bundle with its icon and an ad-hoc signature for local use. It is not notarized or a published Mac release. The UI uses macOS system fonts, native window decorations and Command shortcuts in manager fields. Text clipboard sharing is available when enabled per connection; it uses the system `pbcopy`/`pbpaste` tools.

This preview supports the connection manager and software-rendered RDP sessions. H.264 decoding, audio, microphone, camera, printing, smart cards, serial devices, native file pickers, RemoteApp windows, recording and Windows integrated authentication are not implemented on macOS. The graphics pipeline advertises no H.264 decoder and uses its other codecs. Automatic Windows installer updates do not apply. Connections currently live in `~/rdp-rs`.

## Linux

There are no packages yet. The `rdp` protocol library builds from source (`cargo build -p rdp-proto`).

## Verifying a download

`SHA256SUMS.txt` in each release lists every package:

```sh
sha256sum -c SHA256SUMS.txt --ignore-missing          # Linux
shasum -a 256 -c SHA256SUMS.txt --ignore-missing      # macOS
```

On Windows, compare it with `Get-FileHash .\remora-<version>-setup.exe`.
