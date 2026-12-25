<p align="center"><img src="assets/logo.svg" width="96" height="96" alt="Remora logo"></p>

# rdp-rs

A Remote Desktop Protocol client written from scratch in Rust, from the
Microsoft Open Specifications. No RDP library is used: the connection
sequence, NLA (CredSSP + NTLMv2), the bitmap codecs, virtual channels,
clipboard, drive redirection and live resize are all implemented here, down to
MD4, MD5, HMAC-MD5, RC4 and the ASN.1 DER/BER/PER encodings. Only TLS
([rustls](https://github.com/rustls/rustls)) and SHA-256/randomness
([ring](https://github.com/briansmith/ring)) come from crates.

**Remora** is the Windows app built on it: every remote PC in one window,
each session in its own tab. Website: [remora.renner.dev](https://remora.renner.dev).

![Remora with a session open: the connections sidebar, the remote desktop in a tab and the floating session toolbar (sample data)](docs/images/session.webp)

> **Status: stable ([v1.1.0](https://github.com/rennerdo30/rdp-rs/releases)).**
> Connects to Windows with NLA for everyday use through the graphics pipeline
> (GFX, H.264, the default) and classic bitmap codecs. Please report any
> server quirks or bugs you run into.

A native macOS preview can be built and installed locally; see [macOS installation and feature limits](docs/INSTALL.md#macos-preview).

## What Remora does

| | |
|---|---|
| ![Home: quick connect, live sessions with thumbnails, favourites](docs/images/home.webp) | ![The command palette over a session](docs/images/palette.webp) |
| **Home** shows every running session with a live thumbnail, your favourites and recent PCs. Quick connect takes a name, an address or `user@host:port`. | **Ctrl+K** searches sessions, connections, apps, groups and commands. **Ctrl+Alt+K** opens it inside a session. |
| ![A failed sign-in: the cause, what to try, and where in the connection it stopped](docs/images/failed-password.webp) | ![The side panel's Sharing page in a running session](docs/images/panel-sharing.webp) |
| **Connecting** shows each step; a failure says why, where it stopped and what to try. | **Sharing** (clipboard with files, folders, printers, smart cards, sound, microphone) is off until you switch it on, live. |

Also: any subset of your monitors with one window each, RemoteApp programs in
their own windows, Smart Sizing (scale to fit and 1:1 scrollbars), H.264
(AVC420 and AVC444), keyboard layout handling, Kerberos single sign-on, an
encrypted password vault, trust-on-first-use certificates, SSH connections and
jump hosts, an optional server helper, dark and light themes, and MP4 recording
with optional audio. No account and no telemetry.

**Documentation:** [Getting started](docs/GETTING-STARTED.md) ·
[User guide](docs/USER-GUIDE.md) · [Keyboard shortcuts](docs/SHORTCUTS.md) ·
[Troubleshooting](docs/TROUBLESHOOTING.md) · [Security and privacy](docs/SECURITY.md) ·
[Install](docs/INSTALL.md)

## RDP coverage: about 87 %

Of the 38 features a full RDP client offers (below), 30 are done and 6 partly (87 %, counting a partial one as half). That covers the everyday desktop: logon with NLA, the picture, keyboard and mouse, clipboard, drives, printers, smart cards, ports, cameras and sound. USB and plug and play devices are missing: they need a driver on this PC to take a device away from Windows. [docs/COVERAGE.md](docs/COVERAGE.md) goes through the specifications one by one, for the client and for Remora Host, and says what was checked against a real server.

<details>
<summary>Feature list</summary>

| Area | Feature | | Spec |
|---|---|---|---|
| Connection and security | Connection sequence (X.224, MCS, GCC, capabilities, finalization) | ✅ | MS-RDPBCGR |
|  | TLS and NLA (CredSSP with NTLMv2) | ✅ | MS-CSSP, MS-NLMP (with RFC 5929 channel bindings) |
|  | Kerberos authentication | ✅ | MS-KILE via Windows SSPI Negotiate; single sign-on |
|  | Legacy RDP security (RC4, no TLS) | ✅ | MS-RDPBCGR 5.3: opt-in per connection; 40/56/128-bit RC4, salted MAC, key updates; FIPS level (Triple DES, HMAC-SHA-1) |
|  | Licensing | ✅ | MS-RDPELE: 'valid client', new and upgraded licenses with platform challenge; licenses kept in `%LOCALAPPDATA%\rdp-rs\licenses` |
|  | Auto-reconnect and heartbeat | ✅ | MS-RDPBCGR 5.5, 2.2.16 |
|  | Server certificate check | ✅ | trust on first use |
|  | Session broker redirection | ✅ | MS-RDPBCGR 2.2.13: followed while connecting and mid-session |
|  | RD Gateway | ◐ | MS-TSGU: HTTP/WebSocket and RPC over HTTP (MS-RPCH) with NTLM; no UDP |
|  | UDP transport and multitransport | ◐ | MS-RDPEMT, MS-RDPEUDP: reliable UDP with TLS, Soft-Sync, TCP fallback; opt-in; no lossy UDP (DTLS), no RDP-UDP v3 |
|  | Network auto-detect | ✅ | MS-RDPBCGR 2.2.14: "Detect automatically" speed; RTT and bandwidth answered, results in the session panel |
| Graphics | Bitmap updates (planar, interleaved RLE) | ✅ | MS-RDPBCGR, MS-RDPEGDI |
|  | Bulk compression (MPPC, NCRUSH, XCRUSH) | ✅ | MS-RDPBCGR 3.1.8, MS-RDPEGDI |
|  | Drawing orders and glyph cache | ◐ | MS-RDPEGDI: primary, secondary and offscreen orders; glyph, brush and bitmap caches; off by default (`--drawing-orders`), a Windows server failed with them |
|  | Persistent bitmap cache | ◐ | MS-RDPBCGR 2.2.1.17: only together with drawing orders; kept per server in `%LOCALAPPDATA%\rdp-rs\bitmap-cache`, 100 MB cap |
|  | Graphics pipeline: ZGFX, surfaces, ClearCodec, Progressive | ✅ | MS-RDPEGFX |
|  | H.264 AVC420 | ✅ | MS-RDPEGFX 2.2.4.4 |
|  | H.264 AVC444 | ✅ | MS-RDPEGFX 2.2.4.5, 2.2.4.6 (AVC444v2) |
|  | RemoteFX surface bits (RDP 7) | ◐ | MS-RDPRFX, MS-RDPNSC: Set/Stream Surface Bits with RemoteFX and NSCodec, frame acknowledgement; off by default (`--surface-commands`), a Windows server failed with them |
|  | Pointer shapes | ✅ | MS-RDPBCGR 2.2.9.1.1.4 |
|  | Display Control (resize, scaling) | ✅ | MS-RDPEDISP; plus client-side Smart Sizing (scale to fit) and 1:1 scrollbars |
|  | Multiple monitors | ✅ | MS-RDPBCGR 2.2.1.3.6: any chosen monitors, one window each |
| Input | Keyboard and mouse (fast-path) | ✅ | MS-RDPBCGR 2.2.8.1.2 |
|  | Unicode keyboard input | ✅ | touch keyboard, emoji panel, injected text |
|  | Touch and pen | ✅ | MS-RDPEI: multi-touch and pen (pressure, tilt) from the session windows |
| Device redirection | Clipboard: text, images, files and folders | ✅ | MS-RDPECLIP |
|  | Drives | ✅ | MS-RDPEFS |
|  | Printers (Easy Print) | ✅ | MS-RDPEPC |
|  | Smart cards | ✅ | MS-RDPESC |
|  | Serial and parallel ports | ✅ | MS-RDPESP: COM and LPT, live on and off |
|  | USB devices | — | MS-RDPEUSB |
|  | Cameras | ✅ | MS-RDPECAM: Media Foundation capture; opt-in per connection |
|  | Plug and play devices | — | MS-RDPEPNP |
| Audio and video | Audio playback | ✅ | MS-RDPEA: PCM, ADPCM, AAC, MP3 (WASAPI) |
|  | Microphone | ✅ | MS-RDPEAI (WASAPI) |
|  | Video redirection | ◐ | MS-RDPEVOR with MS-RDPEGT: opt-in; no MS-RDPEV (TSMF) |
| Remote apps and collaboration | RemoteApp (seamless windows) | ✅ | MS-RDPERP: apps per connection, one window each, taskbar |
|  | Multiparty and shadowing | ✅ | MS-TSTS RpcShadow2, MS-RA, MS-RDPEMC, MS-RDPEPS: the Sessions dialog and `--shadow`, invitation files, control requests |

</details>

## Install

Windows: download the setup or the portable zip from
[Releases](https://github.com/rennerdo30/rdp-rs/releases); details in
[docs/INSTALL.md](docs/INSTALL.md). Releases are prepared as described in
[docs/RELEASING.md](docs/RELEASING.md).

With Rust: `cargo install remora-client --locked` builds Remora from
[crates.io](https://crates.io/crates/remora-client) and installs `remora`. The protocol
library is [`rdp-proto`](https://crates.io/crates/rdp-proto) (`use rdp::...`).

## Features

- **Connection:** X.224 negotiation (TLS, NLA, NLA with early user authorization), TLS upgrade, CredSSP v6 with NTLMv2 (RFC 5929 channel bindings, MIC, key exchange, sealing, public key binding) or Kerberos via Windows SSPI, MCS/GCC, licensing (MS-RDPELE), capability exchange, finalization, reactivation, session broker redirection, RD Gateway (HTTP/WebSocket and RPC over HTTP), opt-in reliable UDP transport, opt-in legacy RDP security (RC4/FIPS), and auto-reconnect with heartbeat.
- **Display:** graphics pipeline (MS-RDPEGFX: ZGFX, ClearCodec, Progressive, H.264 AVC420/AVC444, the default); fast-path and slow-path bitmap updates (planar 32 bpp and interleaved RLE 15/16/24 bpp), drawing orders, persistent bitmap cache, live resize (MS-RDPEDISP), Smart Sizing (scale to fit and 1:1 scrollbars), multi-monitor, RemoteApp, and MP4 recording (with optional AAC audio).
- **Input:** fast-path keyboard (scancodes, Remote/Automatic/Translate modes, Unicode text), mouse (buttons, wheel), multi-touch and pen (MS-RDPEI), configurable Windows key forwarding, and Ctrl+Alt+Del button.
- **Sharing, switchable live without reconnecting:** clipboard (text, images, files and folders, both ways), shared folders (drive redirection, confined to the shared folder), printers (Easy Print / XPS, no drivers on the server), smart cards (MS-RDPESC, forwarded to the local WinSCard), serial/parallel ports (COM/LPT), cameras (MS-RDPECAM), sound playback (MS-RDPEA over WASAPI: PCM, ADPCM, AAC, MP3), microphone (MS-RDPEAI over WASAPI), and the optional server helper (`remora-agent`) for end-to-end encrypted file/folder transfer, link opening and server graphics tuning.
- **Cursor:** the remote pointer shapes (32/24/16/8/1 bpp, large pointers) as native cursors.
- **SSH:** SSH hosts sit in the connection manager next to RDP ones and open Windows' own OpenSSH client in a terminal (a Windows Terminal tab when installed). An RDP connection can go through an SSH jump host (a `direct-tcpip` tunnel, signed in with a key file—including passphrase-protected keys—the OpenSSH agent or Pageant).
- **Client UI:** one window with a collapsible connections sidebar, Home view with live thumbnails, `Ctrl+K` command palette, a tab per session and a floating or docked control panel per session. Saved connections live in `%APPDATA%\rdp-rs`; passwords are saved only in the encrypted vault, after you set a master password ([docs/SECURITY.md](docs/SECURITY.md)).

## Not yet

USB and plug and play devices, lossy UDP and MS-RDPEV video. Everything listed as done above is built and unit tested; most
of it has not yet been tried against every kind of Windows server.

Built but not yet tried against a real server: RD Gateway over RPC, shadowing,
UDP itself (only the fallback to TCP is checked) and video redirection (Windows
opens its channels but did not redirect a video in tests). The user guide and
[troubleshooting](docs/TROUBLESHOOTING.md) list each feature's limits.

## Layout

| Crate | What |
|---|---|
| [`crates/rdp`](crates/rdp) | Protocol library (`rdp-proto`): connection sequence, session loop, codecs, graphics pipeline, gateway, virtual channels (`cliprdr`, `rdpdr`, `drdynvc`, Display Control, audio, camera, RemoteApp, shadowing) and server module. No UI. |
| [`crates/remora`](crates/remora) | Remora (`remora-client`), the Windows client: connection manager, session tabs, Smart Sizing, MP4 recording, SSH jump tunnel, headless PNG screenshot. |
| [`crates/remora-link`](crates/remora-link) | End-to-end encrypted helper protocol (Noise XX + ChaCha20-Poly1305) shared by Remora and `remora-agent`. |
| [`crates/remora-agent`](crates/remora-agent) | Optional per-user server helper for Windows hosts: encrypted file/folder transfer, link opening, session status and graphics tuning. |
| [`crates/remora-update`](crates/remora-update) | Remora's update checks: GitHub release discovery, version order, checksums, bounded HTTPS downloads. |
| [`crates/remora-host`](crates/remora-host) | Experimental RDP server preview (`remora-host`), not included in release packages. |

## Build and run

Requires the Rust toolchain pinned in `rust-toolchain.toml` (rustup installs it).

```
# connection manager
cargo run -p remora-client

# one session straight from the command line (password from RDP_PASSWORD or a prompt)
cargo run -p remora-client -- 192.168.1.20 -u DOMAIN\user
cargo run -p remora-client -- 192.168.1.20:3390 -u user -d DOMAIN --size 1600x900

# headless: wait until the screen settles, save a PNG, disconnect
cargo run -p remora-client -- 192.168.1.20 -u DOMAIN\user --screenshot desk.png --wait 15

# protocol trace to stderr (sent PDUs as hex; the Client Info PDU with the password is redacted)
cargo run -p remora-client -- 192.168.1.20 -u DOMAIN\user -v

# render the UI offscreen with sample data
cargo run -p remora-client -- --snapshot-ui ui.png --scale 1.5

# retake the website and user guide screenshots (needs ffmpeg)
pwsh scripts/screenshots.ps1
```

In `cmd.exe`, write `DOMAIN\user` without quotes (cmd keeps single quotes literally).

Keys: in the Connections tab, Enter connects, Tab moves between fields, Ctrl+N
creates and Ctrl+S saves a connection. Click into a session to send it the
keyboard; Ctrl+Alt+Home gives the keyboard back. Ctrl+Tab switches tabs.

`.cargo/config.example.toml` is the maintainer's optional local setup (shared
sccache, rust-lld, build output outside the repository); plain `cargo build`
needs none of it.

## UI rendering

The client draws its UI on the CPU (winit + softbuffer, with the canvas and
text renderer from [ffwd](https://github.com/rennerdo30/ffwd)). There is no
frame loop and only changed rectangles are presented: UI changes are diffed in
64 × 16 tiles and session updates present just the rectangles the server
updated. That keeps the client cheap when it runs inside a remote session
itself, where GPU rendering would fall back to software.

## Tests

`cargo test` covers the crypto primitives (RFC vectors), NTLMv2 (MS-NLMP 4.2.4
vectors), DER/TSRequest encoding, MCS/GCC/PDU framing, both bitmap codecs,
fast-path reassembly and input, the virtual channel framework, dynamic
channels and Display Control, the clipboard channel (MS-RDPECLIP example
bytes) drive redirection (including path-escape tests), printer and smart card
redirection (NDR encoding) and pointer decoding.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.

This project is not affiliated with or endorsed by Microsoft. "Remote Desktop
Protocol" is used descriptively; the implementation follows Microsoft's
published Open Specifications.
