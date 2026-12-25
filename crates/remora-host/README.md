# Remora Host (experimental)

An RDP server written from the Microsoft Open Specifications, on the `rdp`
crate's server module. Remora (or our `rdp` client) connects to it and sees
the machine's desktop, with keyboard and mouse. This is an early version: no
sound, one monitor, one client at a time, and a shared clipboard (text and
images, `--clipboard`) on macOS only.

## What works

- TLS with a self-signed certificate made on first run, and on top of it
  NLA (CredSSP with NTLMv2) for clients that offer it, as mstsc and Remora
  do. A client that offers no TLS is refused (SSL_REQUIRED_BY_SERVER);
  plaintext and legacy RDP security are never used. A client that offers
  only TLS signs in with the password in the Client Info PDU, inside TLS.
- The host's own password (any user name). Over NLA the password never
  reaches the host: NTLM proves it against the password's NT hash. Over
  TLS alone it is checked against an Argon2id hash. Wrong passwords (NLA
  or not) are answered after a delay that doubles per failure (1 s up to
  30 s), and after 5 failures in a minute the address is refused for the
  rest of that minute.
- The desktop as 32 bpp fast-path bitmap updates of the 64 x 64 tiles that
  changed, at most 30 per second; Refresh Rect and Suppress Output. The tiles
  are compressed (planar codec, lossless); `compression = "none"` in
  `host.toml` sends them raw.
- Keyboard (scancodes and Unicode) and mouse (move, five buttons, vertical
  and horizontal wheel), fast-path and slow-path.
- Backends: `--demo` (a test pattern that shows the input it receives, on any
  platform), Windows (DXGI Desktop Duplication of the primary monitor,
  SendInput) and macOS (ScreenCaptureKit of the main display, Quartz events).
  Linux runs `--demo` only for now.

## Try it locally with the demo pattern

The demo captures nothing and injects nothing, so it is safe on any PC.

```
remora-host set-password
remora-host run --demo --bind 127.0.0.1
```

`run` prints the certificate fingerprint and whether NLA is on. Connect with
Remora to `127.0.0.1:3390` (any user name, the host password) and compare the
fingerprint Remora shows with the printed one. You see moving bars and a
seconds counter; your input appears in the picture: a crosshair at the mouse,
the last scancode (green while held), the last typed character as hex and a
square per mouse button. The host's console logs each key and button.

From a terminal: `set RDP_PASSWORD=...` then `remora 127.0.0.1:3390 -u me`.

## Run the real Windows backend (on another machine)

Never on the PC you work at: the client's input goes to that desktop.

1. Copy `remora-host.exe` to the machine (for example a test PC or VM) and
   log on there as the user whose desktop should be shared.
2. `remora-host set-password`, then `remora-host run` (port 3390, all
   interfaces). It prints the fingerprint and a warning that it is reachable
   from the network.
3. Allow the port in the firewall for your network only, for example
   (elevated): `netsh advfirewall firewall add rule name="Remora Host"
   dir=in action=allow protocol=TCP localport=3390 remoteip=localsubnet`.
4. Connect from Remora to `<machine>:3390`. Ctrl+C on the host ends it; the
   firewall rule stays until you delete it
   (`netsh advfirewall firewall delete rule name="Remora Host"`).

The host runs in the user's session: the lock screen, UAC prompts and
Ctrl+Alt+Del (the secure desktop) are not captured and take no input, and
windows of elevated programs ignore its input unless the host runs elevated.
An HDR desktop is not supported yet.

## Run the macOS backend (on another machine)

Never on the Mac you work at: the client's input goes to that desktop.

1. Copy `remora-host` to the Mac and log on there as the user whose desktop
   should be shared. The host runs in that user's session.
2. Grant two permissions to the program that runs `remora-host` (the
   terminal app when you start it from a shell, or the `remora-host` binary
   itself when something else launches it), in System Settings > Privacy &
   Security:
   - **Screen & System Audio Recording** (needed): without it the host
     refuses to start. The first refusal also makes macOS show its prompt;
     allow it there or in the settings, then start the host again (macOS
     applies the grant to programs started afterwards).
   - **Accessibility** (needed for input): the host requests permission to
     post keyboard and mouse events at startup. Clients can watch while
     permission is missing. Approve the request on the Mac. Restart the host
     if macOS does not apply the new permission to the running process.
3. `remora-host set-password`, then `remora-host run` (port 3390, all
   interfaces). It prints the fingerprint and a warning that it is reachable
   from the network. The first time, macOS may ask whether `remora-host` may
   accept incoming network connections: allow it, or run with
   `--bind 127.0.0.1` and an SSH tunnel.
4. Connect from Remora to `<mac>:3390`. Keys and mouse buttons a client
   still holds when its session ends are released (the host core does this
   for every backend). Ctrl+C ends the host process at once without that
   cleanup, so disconnect the client first.

A Mac nobody sits at has a sleeping display, and ScreenCaptureKit lists no
display then. The host wakes it (an IOKit power-management call; it posts no
keyboard or mouse event) when it starts and before every attempt to start the
capture that finds the display asleep, and holds the display awake while a
client is connected (`pmset -g assertions` shows "Remora Host session"). If
the capture cannot start yet, the host starts anyway, listens, and tries
again while a client is connected: the first picture can take a few seconds
after the client connects. A MacBook with its lid closed and no external
display may have no display at all to capture; the host then refuses to
start and says so.

When the Mac is locked, waking the display brings up the lock screen:
ScreenCaptureKit delivers frames for it (measured: the capture starts and
frames arrive while the screen is locked; what the client's picture shows of
the lock window has not been looked at yet). The client's keyboard and mouse
input does not reach the login or lock window (the host runs in the user's
session; that is a later issue), so a locked Mac can be watched but not
unlocked from the client.

Limits: the main display only (at its native resolution, 30 frames per
second at most). If macOS stops the capture (display sleep or
reconfiguration, a permission change) the host restarts it, at most once per
second, and ends the session only after 30 s without success while a client
is connected (the host itself never gives up, and every session starts a
whole 30 s window); while macOS answers slowly, one restart attempt holds up
the picture and the client's input for at most 7 s. A display
resize or mode change does not resize the session: the new display is scaled
into the old picture size until the client reconnects. No input for the login window or lock screen (the host runs in
the user's session); the pointer shape is not sent (the client draws its own pointer);
Caps Lock follows the client, Scroll, Num and Kana Lock mean nothing on a Mac;
the Windows keys are Command and Alt is Option (Apple's own mapping for PC
keyboards).

### Menu bar status on macOS

Run `python3 crates/remora-host/macos/install-menu-bar.py` from the checkout
as the signed-in Mac user with Xcode or the Command Line Tools installed.
The monitor icon starts at login. Its light fills when Remora Host is
listening. The menu shows the listening addresses and opens the server log
folder when one exists. It can start, stop, and restart per-user Remora
Host LaunchAgents. Stopping or restarting the server disconnects active
sessions. Quitting the menu bar item closes the indicator.

## Security model

- TLS protects everything after the X.224 negotiation. With NLA the password
  never travels: NTLM proves it, and CredSSP ties the proof to the
  certificate's public key, so a man in the middle with another certificate
  cannot log on or learn the password. A client without NLA sends the
  password inside TLS in the Client Info PDU, so check the fingerprint on
  first connect: a man in the middle with another certificate would
  otherwise learn the password.
- The password is stored as an Argon2id hash (64 MiB, 3 passes) in
  `password.argon2` and as its NT hash in `password.nt` (needed to check an
  NTLM proof); the password itself is never stored or logged. **The NT hash
  is password-equivalent for NTLM**: whoever can read it can log on to the
  host over NLA without knowing the password, and it is only an unsalted MD4,
  so keep the data directory private. It is protected exactly like the TLS
  key below (DPAPI on Windows, a 0600 file elsewhere).
- Upgrading from a version without NLA: run `remora-host set-password` again.
  Until then the host starts with NLA off, says so once, and serves TLS
  clients as before; a TLS sign-in with the right password also stores the
  NT hash, which turns NLA on without a restart.
- The private key is `host-key.bin`: DPAPI-protected (user scope) on Windows,
  a 0600 file in a 0700 directory elsewhere. A key that cannot be read is
  kept as `host-key.bin.old` and a new identity is made (the fingerprint
  changes and clients warn).
- Files live in `%LOCALAPPDATA%\rdp-rs\host` (Windows),
  `~/.local/share/rdp-rs/host` (Linux) or
  `~/Library/Application Support/rdp-rs/host` (macOS); `--data-dir` overrides.
- One client at a time: a second connection is closed at once while a session
  is active (refusing is safer than taking over a session without a prompt).

## Connecting with mstsc (Windows Remote Desktop Connection)

Run `remora-host set-password` once (again after upgrading from a version
without NLA), then `remora-host run`; its first lines say "NLA is on". In
mstsc enter `<machine>:3390` as the computer, and any user name. mstsc warns
about the self-signed certificate (the host prints its SHA-256 fingerprint
when it starts); accept it for a machine you trust. mstsc then asks for the
password: the host password. There is no logon screen of the shared machine
to go through: the NLA sign-in is the logon.

The host takes NTLM both raw (as Remora sends it) and wrapped in SPNEGO (as
Windows' Negotiate package sends it). mstsc has not been tried against the
host yet; Remora's own client connects. If mstsc is refused, read the host's
log first (`-v` adds protocol traces): an NLA line there names the error and
the first byte and size of the token it could not use.

See `docs/HOST.md` for the architecture and the roadmap.
