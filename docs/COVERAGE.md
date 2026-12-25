# How much of RDP is implemented

An index of the Remote Desktop protocol family against this repository's code,
specification by specification. Taken from the code on 2026-12-25
(1.1.0-beta.2 and the changes listed as unreleased), not from the feature
table in the README, which counts what a user sees.

| | Specifications | Done | Partly | Missing | Score |
|---|---|---|---|---|---|
| **Client** (Remora) | 36 | 16 | 10 | 10 | **58 %** |
| **Server** (Remora Host) | 36 | 0 | 4 | 32 | **6 %** |

A partly done one counts half. For the server the specifications say little
about how usable it is, so [its section](#server-remora-host) also has a
feature list: about **30 %** of what a complete RDP server offers.

**Checked against a real Windows server:** 9 of the client's 26. The others
have unit tests, most of them with the specification's own example bytes, but
no recorded run against a server.

## Reading the tables

- ✅ everything a current Windows server uses of it
- ◐ usable, but a part that servers can use is missing or switched off
- — not implemented
- **Live**: a run against a real Windows server is recorded (Pair Desk, the
  changelog or a `scripts/*-vm-test.py` run). **Tests**: unit tests only.

36 specifications count: the members of MS-RDSOD plus MS-RDPEDISP, MS-RDPEGT
and MS-RDPADRV. Left out are MS-RDPEDC and MS-RDPCR2 (the desktop composition
of Windows 7 and 8, which no current server offers) and MS-RDPET (telemetry).

## Client

### Connection, transport and session

| Specification | | Evidence | What is missing |
|---|---|---|---|
| MS-RDPBCGR, core protocol | ◐ | Live | Restricted Admin and Remote Credential Guard, Entra ID sign-in (RDSAAD), compression of what the client sends. The server's beep, keyboard light and IME status messages are ignored |
| MS-RDPELE, licensing | ✅ | Tests | Never run against a license server |
| MS-RDPEDYC, dynamic channels | ◐ | Live | Compressed data (closes the channel) |
| MS-RDPEMT, multitransport | ◐ | Tests | Reliable only. Off by default; live only the fallback to TCP was seen |
| MS-RDPEUDP, UDP transport | ◐ | Tests | No lossy mode (needs DTLS), no error correction |
| MS-RDPEUDP2, UDP version 2 | — | | |
| MS-TSGU, RD Gateway | ◐ | Tests | WebSocket and RPC over HTTP work in tests. No UDP, no plain HTTP channel pair, NTLM sign-in only |
| MS-RDPEPS, session selection | ◐ | Tests | Version 1 (invitations). No version 2, which Hyper-V consoles need |
| MS-TSTS, session control | ◐ | Tests | Only listing sessions and shadowing |
| MS-TSWP, RemoteApp and desktop feed | — | | |
| MS-RDPEECO, echo | — | | Small. Servers measure the round trip with it |
| MS-RDPEAR, authentication redirection | — | | Belongs to Remote Credential Guard |
| MS-RDPEWA, WebAuthn | — | | Passkeys and security keys inside the session |

Sign-in uses MS-CSSP with passwords (no smart card logon), the crate's own
NTLMv2 (MS-NLMP), and Kerberos through the platform. Live.

### Picture and input

| Specification | | Evidence | What is missing |
|---|---|---|---|
| MS-RDPEGFX, graphics pipeline | ◐ | Live | 16 of 19 server messages. No surface-to-window or scaled mapping, no cache import, no Alpha or plain RemoteFX codec. ClearCodec, Progressive, AVC420, AVC444 and AVC444v2 are in |
| MS-RDPEGDI, drawing orders | ◐ | Tests | **Off by default**: a Windows server failed its encoding with them (0x112F) or dropped the connection. The planar codec and the bulk compression from this document are on, and live |
| MS-RDPRFX, RemoteFX | ✅ | Tests | Used by the graphics pipeline. As surface commands (Windows 7) off by default, for the same reason |
| MS-RDPNSC, NSCodec | ✅ | Tests | As above |
| MS-RDPEDISP, resize and scaling | ✅ | Live | |
| MS-RDPEVOR, video | ✅ | Tests | Off by default. Windows 11 opened the channels but never sent a video |
| MS-RDPEGT, geometry for video | ✅ | Tests | As above |
| MS-RDPEV, older video redirection | — | | |
| MS-RDPEI, touch and pen | ✅ | Tests | Never tried with a touch screen |

### Devices, sound and apps

| Specification | | Evidence | What is missing |
|---|---|---|---|
| MS-RDPECLIP, clipboard | ✅ | Live | Text, images, files and folders. Formatted text (HTML, RTF) is refused |
| MS-RDPEFS, drives and the device core | ✅ | Live | Live for the core; no recorded run with a shared folder |
| MS-RDPEPC, printers | ◐ | Tests | The server's messages about saved printer settings and the XPS mode are ignored |
| MS-RDPEXPS, printer settings dialog | — | | |
| MS-RDPESC, smart cards | ✅ | Live | |
| MS-RDPESP, serial and parallel ports | ✅ | Live | |
| MS-RDPECAM, cameras | ✅ | Live | |
| MS-RDPEUSB, USB devices | — | | Needs a driver on this PC |
| MS-RDPEPNP, plug and play devices | — | | Needs a driver on this PC |
| MS-RDPEA, sound | ✅ | Tests | PCM, ADPCM, AAC, MP3 |
| MS-RDPEAI, microphone | ✅ | Tests | |
| MS-RDPADRV, volume and drive letters | — | | |
| MS-RDPERP, RemoteApp | ✅ | Tests | |
| MS-RDPEMC, shared desktops | ✅ | Tests | |

## Server (Remora Host)

Four specifications are touched, none completely: MS-RDPBCGR (connection,
bitmaps, input), MS-RDPEGDI (the planar codec), MS-RDPELE (only "no license
needed") and MS-RDPECLIP (on macOS). Dynamic channels do not exist on the
server side, and with them everything that runs on top: the graphics pipeline,
resize, microphone, touch, cameras.

| Feature | | State |
|---|---|---|
| Connection over TLS | ✅ | Self-signed certificate with a protected key |
| Password sign-in | ✅ | The host's own password (Argon2id), rate limited. No Windows accounts |
| Network Level Authentication | ◐ | Written, reviewed and confirmed with mstsc, but only in pull request #20, which is not merged and now conflicts |
| Picture, changed areas only | ✅ | At most 30 pictures per second |
| Compressed picture | ✅ | Planar, lossless: good for windows and text, poor for video |
| Keyboard and mouse | ✅ | On macOS not confirmed yet (RDP-94) |
| Clipboard: text and images | ◐ | macOS only |
| Windows, macOS, Linux | ◐ | Windows and macOS. Linux has only the demo picture |
| Graphics pipeline | — | |
| H.264 | — | |
| Pointer shape | — | An encoder exists (`server_ext::pointer`), nothing uses it |
| Resize to the client's window | — | The messages exist (`server_ext::display`), nothing uses them |
| Several monitors | — | |
| Clipboard: files | — | |
| Sound | — | |
| Microphone | — | |
| Drives, printers, smart cards | — | |
| Touch and pen | — | |
| Dynamic channels | — | |
| Reconnect to a running session | — | |
| More than one client | — | |
| Lock screen, UAC prompts, running as a service | — | |

5 done and 3 partly of 22: about 30 %.

**Which clients can use it.** Without NLA, Windows' own Remote Desktop
Connection (mstsc) cannot sign in: when a server offers only TLS it sends an
empty user name and password and expects a sign-in screen. Until pull request
#20 is merged, the host works with Remora and other clients that send the
password.

**Settings without effect.** `host.toml` accepts `scale`, `cursor` and
`idle_timeout_secs`, but nothing reads them yet.

## Keeping this current

Change the row together with the code. The counts at the top are the rows of
the tables: ✅ is one, ◐ a half.
