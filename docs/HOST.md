# Remora Host: architecture

Remora Host is an experimental RDP server (Pair Desk RDP-51, MVP RDP-52). It
serves one machine's desktop to Remora or another RDP client. How to try it
and its security model for users: `crates/remora-host/README.md`.

## Layers

| Layer | Where | What it does |
|---|---|---|
| Protocol | `crates/rdp/src/server/` | Server side of MS-RDPBCGR, sans-IO, next to the client in the same crate and reusing its encoders and parsers |
| Transport | `rdp::server::transport` | TCP, the TLS upgrade (rustls as server), PDU framing; a reader thread, so no socket read timeouts |
| Core | `crates/remora-host/src/host.rs`, `tiles.rs` | Accept loop, one session at a time, logon check, frame pacing, damage tiles, input delivery |
| Identity | `auth.rs`, `cert.rs`, `paths.rs` | Argon2id password hash, the password's NT hash for NLA (protected like the key), rate limit, self-signed certificate with a protected key, data directory |
| Backends | `backend/` | `Capturer`, `InputSink`, `Authenticator`; demo, Windows, macOS, unsupported (Linux) |

### Protocol module (`rdp::server`)

- `connect`: X.224 Connection Request and Confirm/Failure (2.2.1.1, 2.2.1.2),
  MCS Connect Initial/Response (2.2.1.3, 2.2.1.4), GCC client and server data
  blocks, Erect Domain, Attach User, Channel Join, Send Data, Disconnect
  Provider Ultimatum.
- `pdu`: Client Info (2.2.1.11), the licensing "valid client" message
  (2.2.1.12), Demand Active and Confirm Active (2.2.1.13), finalization
  (2.2.1.14 to 2.2.1.22), Set Error Info (2.2.5.1.1), Refresh Rect and
  Suppress Output (2.2.11.2, 2.2.11.3), Shutdown Request (2.2.2.2).
- `input`: fast-path input (2.2.8.1.2) and the slow-path Input Event PDU
  (2.2.8.1.1.3): scancode, Unicode, mouse, extended mouse, relative mouse,
  synchronize.
- `output`: fast-path output PDUs with fragmentation (2.2.9.1.2), at most
  16,383 bytes each (Windows' client ends the session on larger ones), and
  the default system pointer.
- `server_ext::bitmap`: the picture as 32 bpp TS_BITMAP_DATA of at most
  64 x 64, compressed with the planar codec (MS-RDPEGDI 2.2.2.5.1) or raw
  where that is smaller. The client's Confirm Active decides the form: with or
  without TS_CD_HEADER (NO_BITMAP_COMPRESSION_HDR), with an opaque alpha plane
  unless it sets DRAW_ALLOW_SKIP_ALPHA, and in single PDUs when it sent no
  Multifragment Update Capability Set.
- `session`: the state machine. It is fed one complete PDU at a time and
  queues the PDUs to send; it reports `Logon`, `Active`, `Input`, `Refresh`,
  `Output` (Suppress Output) and `Closed`. The host decides the logon.
- `transport`: `ServerTransport` and `tls_config`; `read_der` frames the
  CredSSP TSRequests (a SEQUENCE of at most 64 KiB).
- `ntlm` (RDP-95): NTLMv2 as the server (MS-NLMP 3.2): parse the NEGOTIATE
  (2.2.1.1), build the CHALLENGE (2.2.1.2: random server challenge, target
  name and information with the NetBIOS and DNS names and a timestamp,
  extended session security, key exchange, 128-bit, sign and seal, version),
  verify the AUTHENTICATE (2.2.1.3, 3.2.5.1.2) from the stored NT hash:
  NTOWFv2 = HMAC_MD5(NT hash, UTF-16LE(UPPER(user) + domain)), the
  NtProofStr compared in constant time, the session base key, the exported
  key (RC4 under it with key exchange), the MIC; then sealing and signing
  (3.4) for CredSSP. It refuses LM and NTLMv1 responses, anonymous logons,
  responses shorter than an NTLMv2_RESPONSE, messages without a MIC,
  oversized fields and any exchange out of order. The user name is
  upper-cased by NTOWFv2, the domain is hashed as sent. The host has one
  password, so any user name is accepted; the user and domain the client
  proved it under are reported.
- `credssp` (RDP-95): CredSSP as the server (MS-CSSP 3.1.5, 2.2.1), sans-IO.
  TSRequest versions 2 to 6 (the lower of the client's and 6); negoTokens
  carry NTLM; pubKeyAuth is opened by the NTLM context and must be the
  binding of the certificate's subjectPublicKey: versions 5 and 6 the
  SHA-256 of "CredSSP Client-To-Server Binding Hash\0", the client's 32-byte
  nonce and the key, versions 2 to 4 the key; the reply is the
  "Server-To-Client" hash, or the key with its first byte incremented. A
  failure after the password was tried is a refusal with errorCode
  STATUS_LOGON_FAILURE (versions 3 and later), which the host delays. authInfo is
  the sealed TSCredentials (2.2.1.2, password credentials only); the
  delegated user, domain and password are returned to the caller, the
  password in a wiped buffer. `early_user_authorization_result` is the
  Early User Authorization Result PDU (MS-RDPBCGR 2.2.10.2).
- `spnego` (RDP-95): NTLM inside SPNEGO (RFC 4178 4.2, MS-SPNG 3.3), in
  the form the client used. A NegTokenInit whose mechTypes list NTLM
  (possibly after Kerberos or NegoEx): the mechToken is taken if it is
  NTLM's NEGOTIATE, otherwise the host answers accept-incomplete with
  supportedMech NTLM and no token and waits for the NEGOTIATE in a
  NegTokenResp. CHALLENGE and the final answer travel in NegTokenResp
  (accept-incomplete, then accept-completed). The client's mechListMIC is the
  NTLM signature (sequence number 0) over the DER of its mechTypes list; it
  is verified before pubKeyAuth is opened, required when NTLM was not the
  first choice, and answered with the host's own (server sequence number 0,
  before the sealed key).
- Negotiation (`connect::select_protocol_nla`): with NLA available
  PROTOCOL_HYBRID_EX when offered, else PROTOCOL_HYBRID, else TLS if
  offered; a client that offers only CredSSP to a host without NLA gets
  SSL_REQUIRED_BY_SERVER (2.2.1.2.2: "if only CredSSP was requested then the
  server only supports TLS").

Every encoder is tested against the client's own parser in the same crate
(and against the spec's example bytes where it has them), so the two halves
cannot drift apart silently.

### Connection sequence (server view)

1. X.224: when the host has NLA (an NLA identity and the NT hash of the
   password) and the client offers PROTOCOL_HYBRID_EX or PROTOCOL_HYBRID, the
   best of them; else PROTOCOL_SSL when offered; else RDP_NEG_FAILURE
   SSL_REQUIRED_BY_SERVER and close. A host without the NT hash (a data
   directory from before NLA) logs that, and serves a client that offers
   HYBRID next to SSL over TLS.
2. TLS handshake with the host certificate.
2a. With HYBRID or HYBRID_EX: CredSSP (MS-RDPBCGR 5.4.5.2, MS-CSSP) inside
   TLS, before any MCS PDU: the client's NTLM NEGOTIATE, the host's
   CHALLENGE, then AUTHENTICATE with pubKeyAuth, the host's binding, and the
   delegated credentials. A wrong password, a wrong binding or a damaged
   message is answered (after the rate limiter's delay) with a TSRequest
   errorCode STATUS_LOGON_FAILURE and the connection closes; each such
   failure counts in the limiter exactly like a wrong Client Info password.
   With HYBRID_EX the Early User Authorization Result PDU (AUTHZ_SUCCESS)
   follows. The CredSSP user is then logged on: the Client Info PDU's
   password, which mstsc leaves empty, is not checked again. The log says
   "(NLA)" or "(TLS)" per logon.
3. MCS Connect Initial; the response's server data: core (echoing the
   client's requested protocols), security (ENCRYPTION_METHOD_NONE and
   ENCRYPTION_LEVEL_NONE: TLS protects the connection), network (I/O channel
   1003, an id from 1004 for each requested static channel, no message
   channel). Static channels are joined and their data ignored: the simplest
   behaviour every client accepts.
4. Erect Domain, Attach User (user channel after the static channels, as
   Windows numbers them), Channel Joins (unknown channels refused).
5. Client Info: over TLS alone the credentials go to the `Authenticator`
   (after a correct password the authenticator may learn the NT hash, see
   the security model); over NLA nothing is checked again. Accepted: the
   licensing "valid client" message and Demand Active. Refused: Set Error
   Info ERRINFO_SERVER_DENIED_CONNECTION, the ultimatum, close.
6. Demand Active with General (fast-path output, refresh rect, suppress
   output), Bitmap (the host's desktop size, 32 bpp), Order (no orders),
   Pointer, Input (scancodes, Unicode, extended mouse, horizontal wheel,
   fast-path), Virtual Channel, Share, Font and Multifragment Update. The
   host's desktop size wins; clients adapt to it.
7. Confirm Active (the client's MaxRequestSize bounds each update), then each
   client finalization PDU is answered: Synchronize, Cooperate, Granted
   Control, Font Map. The session is active; the whole desktop and the
   default pointer are sent.

### Core loop

One thread per session owns the TLS connection. It waits for client PDUs
until the next frame tick, handles them, and at the tick asks the capturer
for a frame (no wait), copies the damaged 64 x 64 cells into its shadow copy
and sends only the cells whose pixels changed, plus any area the client asked
for again. After a picture the next tick is a thirtieth of a second away;
while the capturer has nothing new the host looks again every 5 ms, so what a
key press changes is on its way at once. When pictures take longer than their
interval, waiting input is handled first, for at most one interval (`Pace`).
Nothing is sent while Suppress
Output is in force. Input goes to the `InputSink` as it arrives; a button
event at a new position moves the pointer first. The sink is told when a
session becomes active (`session_started`, before any input), so that it can
drop what the previous client left (the macOS sink takes the real pointer
position again for the first move). The keys and buttons a
client still holds when its session ends (it leaves, the connection breaks,
an error) are released through the sink, on every backend. A second client
is closed at once while a session runs; an address with too many wrong
passwords is closed before TLS.

### Backend traits

```rust
trait Capturer: Send {
    fn size(&self) -> (u16, u16);
    fn next_frame(&mut self, timeout: Duration) -> io::Result<Option<Frame<'_>>>;
}
trait InputSink: Send {
    fn key(&mut self, scancode: u16, extended: bool, down: bool);
    fn unicode(&mut self, ch: u16, down: bool);
    fn mouse_move(&mut self, x: u16, y: u16);
    fn button(&mut self, b: Button, down: bool);
    fn wheel(&mut self, delta: i16, horizontal: bool);
    fn sync(&mut self, toggles: Toggles);
    fn session_started(&mut self) {} // default: nothing
}
trait Authenticator: Send + Sync {
    fn check(&self, user: &str, domain: &str, password: &str) -> bool;
    fn nt_hash(&self) -> Option<NtHash> { None }       // None: no NLA
    fn password_accepted(&self, password: &str) {}      // TLS logon proved it
}
```

A `Frame` is a borrowed BGRA view (rows top-down, a stride) with its damage
rectangles; the first frame covers everything.

- Demo: a gradient and checkerboard; animated, a moving bar pair and a
  seconds counter; the input it receives is drawn into the picture. The
  end-to-end tests use its static mode.
- Windows: DXGI Desktop Duplication of the first output of the default
  adapter (move and dirty rectangles as damage, re-created after
  ACCESS_LOST); SendInput with scancodes, Unicode, absolute coordinates over
  the virtual desktop, X buttons and both wheels; Pause (E1) as VK_PAUSE;
  synchronize toggles Caps, Num and Scroll Lock to the client's state.
- macOS (RDP-92): ScreenCaptureKit of the main display (`SCStream` at the
  display's native pixel size, BGRA, 30 fps at most, no cursor; complete
  frames only, the dirty rectangles as damage; the callback copies the
  changed rows into a shared picture and the capturer hands them over). The
  dirty rectangles are in pixels, as the SDK header documents and as
  measured on a 2x MacBook display (3024x1964 frames, rectangles reaching
  3024 and 1964; `remora-host run -v` traces the first frames' size and
  rectangle extent). When ScreenCaptureKit stops the
  stream with an error (display sleep or reconfiguration, a permission
  change) the capturer starts a new stream at most once per second, shows no
  new picture meanwhile, takes the first frame after the restart as
  wholly changed, re-reads the display geometry for the input mapping, and
  reports an error (which ends the session) only after 30 s without
  success while a client's session is active (the outage window starts
  afresh at every session start; a host without a client never gives up).
  A restart attempt runs on the session thread and holds up input
  and frames for at most 7 s (2 s for the display list, 2 s for the start,
  and up to 3 s of waiting for a display that was just woken; the dead
  stream is stopped on a separate thread and a start that fails or times
  out is stopped there too); at the first start the limit is 5 s each.
  A sleeping display and a locked screen are the normal state of a Mac
  nobody sits at, and ScreenCaptureKit lists no display then. Before every
  start attempt that finds the display asleep (`CGDisplayIsAsleep`), or
  no display listed, the capturer declares user activity to the power
  manager (`IOPMAssertionDeclareUserActivity`, `kIOPMUserActiveLocal`: a
  power-management call, not an input event) and repeats the lookup in
  250 ms steps for up to 3 s. The picture size comes from Quartz
  (`CGDisplayBounds` and the display mode), which knows the display while
  it sleeps (measured on a locked, sleeping MacBook: 3024x1964 pixels,
  1512x982 points), so `ScreenCaptureKitCapturer::new` does not fail
  because of a sleeping display: if no stream can start it begins with
  none, in the outage state, and `next_frame` retries. Only a missing
  Screen Recording grant (checked in `backend()`) or a Mac with no display
  at all (lid closed without an external display, not tested) refuses to
  start. While a session is active the capturer holds a
  `PreventUserIdleDisplaySleep` assertion ("Remora Host session"): the host
  core calls the new `Capturer::session_started` when a session becomes
  active and `Capturer::session_ended` at every session end (client left,
  error, host stop; once per started session, tested end to end), where the
  keys the client held are released. The picture keeps the size the session started with: after a
  display resize the new display is scaled into the old size, and a client
  reconnects to get the new size (desktop resize is on the roadmap);
  Quartz events for input (`CGEventPost` at the HID tap from one HID system
  state source): virtual key codes mapped from the scancodes, flagged with
  the modifiers the client holds, Unicode events with paired surrogates, drag
  events while a button is held, click counts from the user's double-click
  time, line scrolling for both wheels, Caps Lock synchronized through IOKit's
  HID system, re-read before every decision and at most once per second on
  key events.
  The pure mapping, picture and restart-timing logic (`backend/macos/map.rs`,
  `picture.rs`, `outage.rs`) are compiled and tested on every platform. It
  needs Screen Recording (the host refuses to start without it) and Accessibility
  (the host requests event-posting permission at startup and drops input until
  it is granted).
  Main display only; input does not reach the login window or lock screen
  (the host runs in the user's session; a later issue), although the
  picture of a locked screen arrives once the display is woken (frames
  were measured on a locked Mac; the lock window's look in the client has
  not been checked); no cursor shape; not a LaunchAgent yet.
- Linux: an error that says the platform is not supported yet.

## Security model

TLS always; on top of it NLA (CredSSP with NTLMv2) when the NT hash is
stored, or else the password inside TLS in the Client Info PDU, so a client
without NLA must check the certificate fingerprint (Remora asks on first
connect). With NLA the password never reaches the host: NTLM proves it, and
CredSSP binds that proof to the certificate's public key, so a man in the
middle with another certificate fails (no password, no binding). The
password is stored as an Argon2id hash (Client Info logons use Argon2's
constant-time comparison) and as its NT hash (MD4 of the UTF-16LE password,
`password.nt`). **The NT hash is password-equivalent for NTLM**: whoever
reads it can log on over NLA without the password, and it is as strong as
an unsalted MD4: protect it like the key. It is wrapped exactly as the TLS
key is (DPAPI in user scope on Windows, a 0600 file in a 0700 directory
elsewhere), wiped from memory where it is handled temporarily (the running
host keeps it while NLA is on), and removed first when `set-password`
changes the password, so a failed write leaves NLA off, never answering for
the old password. NTLM checks use constant-time comparison. Failures (a
wrong Client Info password and a refused NLA logon alike) are delayed per
address (doubling, up to 30 s) before they are answered and an address is
refused after 5 failures in a minute. The TLS key is DPAPI-wrapped on
Windows and a 0600 file elsewhere. The password is never logged, nor the NT
hash, NTLM and CredSSP tokens, session keys or the delegated credentials;
the parsed Client Info password and the delegated password are wiped after
use (the received TLS buffers are not).

Migration: a data directory with only the Argon2id hash starts with NLA
off, logs once at start that `remora-host set-password` must be run again,
and serves TLS clients as before. A TLS logon with the correct password then
derives the NT hash and stores it (protected as above), after which NLA is
on without a restart. The NTLM exchange needs NTLMv2, extended session
security, Unicode, a 128-bit key, sealing and the MIC: older clients are not
served over NLA (they can use TLS).

## Tests

- `rdp::server` unit tests: every PDU against the client's parser or the
  spec's example bytes, malformed input as errors, and the session state
  machine through a scripted client.
- `crates/remora-host/tests/e2e.rs`: the host on 127.0.0.1 with the static
  demo picture and a recording input sink, and the `rdp` client:
  `client_sees_the_desktop_and_its_input_arrives` (pixel-exact first frame,
  keyboard, Unicode, mouse, both wheels, live updates, a second client
  refused), `wrong_password_is_refused_without_a_picture`,
  `client_without_tls_is_refused`; and for NLA (RDP-95) logon with picture
  and input over HYBRID_EX, a logon whose Client Info password is empty (as
  mstsc's), a wrong NLA password refused after the limiter's delay and
  counted by it, a TLS-only client with the Client Info password on an NLA
  host, a host without the NT hash serving an NLA-offering client over TLS
  and learning the hash, and garbage where the first TSRequest belongs.
- `rdp::server::ntlm` and `credssp` unit tests: the MS-NLMP 4.2.4 NTLMv2
  vectors verified from the NT hash, the crate's own NTLM and CredSSP
  clients against the server, every TSRequest version, and the refusals a
  server must never get wrong (empty, short and NTLMv1 responses, zero
  NtProofStr, wrong password, user and domain casing, anonymous, a changed
  MIC, a changed pubKeyAuth or authInfo at every byte, a binding to another
  key, wrong or missing nonces, replays, garbled and oversized
  TSRequests).
- The Windows and macOS capture and input code is compiled and its pure
  mapping logic is tested; it never runs in tests (it would show the screen
  and type into the desktop of the machine running them).

## Roadmap

1. The graphics pipeline (MS-RDPEGFX) with H.264 (Media Foundation, VA-API,
   VideoToolbox) or a lossless codec. Until then the picture is planar
   compressed bitmaps, which suit user interfaces but not video or photos.
2. Audio output (MS-RDPEA).
3. Several monitors (all outputs, Monitor Layout PDU) and desktop resize.
4. A Windows service that follows the console session and the secure desktop
   (lock screen, UAC), with input for elevated windows.
5. Linux (xdg-desktop-portal RemoteDesktop and ScreenCast with PipeWire; X11
   XShm and XTest) backends. macOS (ScreenCaptureKit, CGEvent, TCC
   permissions) is done for the MVP (RDP-92); still to do there: several
   displays, a LaunchAgent, cursor shapes.
6. The pointer shape (color and large pointers) and a cursor-only update path.
