# remora-agent

A small helper that runs **inside your session on a Windows remote desktop host** and connects that session to the Remora client on your own PC. It uses two dynamic virtual channels of the RDP connection that is already open (`Remora::Ctl` for control, `Remora::Bulk` for file data), so it needs no extra network connection, no firewall rule and no administrator rights.

Everything on these channels is end-to-end encrypted (Noise, then ChaCha20-Poly1305) on top of RDP's own TLS, so RDP proxies and recording gateways see only ciphertext. The protocol is `docs/HELPER-PROTOCOL.md`; the code is the `remora-link` crate.

## What it does

- Opens `Remora::Ctl` whenever a Remora client attaches to the session, and `Remora::Bulk` once Remora has accepted file transfer. Closes them on disconnect and reopens on reconnect. On the console, or under a client without Remora (mstsc), it stays idle and retries only on the next connect (plus a slow backoff: 30 s, doubling, at most 10 min).
- Pairs with Remora (below), then reports session information: locked or not, idle time, CPU and memory load, Windows build, desktop or RemoteApp session, and whether clipboard or drive redirection is disabled by policy. If either is disabled, file transfer is off in both directions.
- Reports the server's graphics settings to Remora (frame-rate cap, H.264/AVC 444 preference, H.264 hardware encoding). When you click **Improve** in Remora, it asks Windows for administrator rights here (the usual UAC prompt in the session, which you confirm or decline), sets 60 fps and H.264, and reports back. **Restore defaults** removes the three values again. A restart of the server applies the frame rate; the next connection the H.264 settings.
- Receives files you drop onto the Remora window into **`Downloads\From Remora`** (see below).
- Sends files to your PC with **Send To > Send to my PC (Remora)** in Explorer.
- Opens links you click in the session in the browser on your own PC (after Remora asks you), once you pick "Remora Agent" as the app for HTTP and HTTPS.
- Runs once per session (a second copy exits).

Supported: Windows 10/11 Pro and Enterprise, Remote Desktop Session Host, RemoteApp sessions, Server Core. It runs quietly in the notification area (see [Tray icon](#tray-icon); omitted automatically on Server Core without a shell); the only windows it shows are the pairing dialog and, for Send To, a message when nothing could be sent.

## Pairing

The agent has one key per user, made on first start and kept DPAPI-protected (only your account on this server can read it) in `%LOCALAPPDATA%\rdp-rs\agent-key.bin`.

Remora has a key of its own too. The first time Remora and the agent meet (or when either key changed), both show the same six-digit code:

- Remora asks you to compare it.
- On the server, a small **"Remora Agent: pair with Remora"** window shows the code with **Confirm** and **Reject**.

Confirm in **both** places only if the codes match. Reject (or closing the server window, or five minutes without an answer) ends the connection.

After both confirmed, each side remembers the other and later sessions pair silently. The agent keeps the Remora PCs you confirmed in `%LOCALAPPDATA%\rdp-rs\agent-clients.json`. **Nothing moves between the server and a PC until the agent knows that PC's key**: a Remora it does not know (another PC, a reinstalled Remora, or a machine in the middle that ends TLS) gets the server window again, even if Remora itself already knows the agent; no file or link leaves the server, and no file it sends is written to `Downloads\From Remora`, before you confirm there.

If pairings with unknown PCs keep ending without an answer on the server (three within ten minutes), the agent refuses unknown PCs without showing a window for a minute, then for longer each time (at most an hour).

**The code on the server travels in the remote picture.** A machine in the middle that rewrites the RDP connection could draw a fake server window with a matching code, and could even click the real one. Comparing fingerprints over another path protects only when **both** sides are pinned, so neither falls back to a code or a window:

- `remora-agent fingerprint` prints this agent's fingerprint (`3f9a 07c2 …`). Have it set as the connection's **helper fingerprint** in Remora (editor, Sharing page): Remora then accepts only this agent and asks no code. (Comparing it by eye with Remora's pairing dialog does not help against a faked picture.)
- `remora-agent trust-client <fingerprint>` pairs a Remora PC by the fingerprint Remora shows in *Settings > Security*. It also switches the agent to **pinned clients only**: from then on a Remora PC the agent does not know is refused without any window, so there is nothing to click.
- `remora-agent strict on` switches pinned clients only on without trusting a PC first (`strict off` switches it off again, unless a trusted PC or the policy keeps it on; `strict` shows the state). An administrator can turn it on for every user with the policy `HKLM\SOFTWARE\Policies\Remora\Agent`, DWORD `PinnedClientsOnly` = 1; the agent only reads it.
- `remora-agent clients` lists the paired Remora PCs (and which were trusted by fingerprint); `remora-agent forget-client <fingerprint>` unpairs one.

If the key file is damaged or cannot be decrypted (for example after an administrator reset your password), the agent makes a new key, keeps the old file as `agent-key.bin.old.1` (`.old.2` the next time, and so on) and logs it; Remora then warns that the agent's key changed and asks you to compare codes again. A key file that cannot be read for the moment (locked, no access) is not replaced: the agent tries again and then stops with an error in the log.

## Tray icon

While it runs, the helper shows the Remora icon in the notification area of the remote session, with a dot for its state:

- **grey:** waiting for Remora (no Remora connected, or still connecting);
- **amber:** a pairing waits for you: compare the code in the helper's window;
- **green:** connected to a Remora PC you confirmed (its name is in the tooltip, with the number of running transfers).

Right-click (or click) it for:
- **Open received files:** `Downloads\From Remora`.
- **Copy this helper's fingerprint**, for Remora's helper fingerprint setting.
- **Paired PCs:** forget one; it has to pair again.
- **Only paired PCs may connect** (`strict on|off`); shown checked and greyed when a policy or a PC trusted by fingerprint keeps it on.
- **Open log folder** and **Quit helper.** Quitting lasts until your next logon or reconnect.

## Updating

From version 0.1.0-beta.9, Remora updates a paired helper itself: when the helper is older than Remora, the side panel's Session page offers **Update helper to …**. Remora downloads the helper of its own version from the release and checks it against the release's checksums. It sends it over the encrypted helper connection, and the helper swaps its exe and restarts (the scheduled task keeps working). It takes updates only from a Remora PC confirmed on this server.

An older helper is replaced by hand once: **Quit helper** in the tray, replace `remora-agent.exe` with the new one (same path), then start it again or reconnect.

A note appears when a pairing waits for you and when a file from Remora arrived. Without a shell (Server Core) there is no icon; the helper works the same.

## Files

**From your PC to the server:** drop files or folders onto the Remora window (when Remora allows files to this server). They land in `Downloads\From Remora` (the folder is created when the first file arrives; a moved Downloads folder is followed).

- An existing file is never replaced: the new one is saved as `name (2).ext`, and so on.
- Files are written as `name.remora-part` with a `name.remora-part.meta` record and renamed when complete and verified (BLAKE3 per 4 MiB block). A dropped connection resumes from the last verified block after you reconnect, also after a restart of the agent.
- The transfer's own working names (`name.remora-part`, `name.remora-part.meta` and its temporary files) are refused; other `.tmp` files are fine. Shortcuts and other files Explorer acts on when it shows, previews or indexes a folder (`.lnk`, `.pif`, `.url`, `.scf`, `.website`, `.library-ms`, `.searchConnector-ms`, `.appref-ms`, `.settingcontent-ms`, `.wsh`, `.theme`, `.themepack`, `.deskthemepack`, `desktop.ini`) are saved with `.download` appended.
- Free space is checked first. One Remora PC can have at most 16 files coming in (running or paused) at a time.
- Received files get the Mark-of-the-Web (`Zone.Identifier`, Internet zone), like a download: Windows warns before running them and Office opens them in Protected View. `Downloads` must be on an NTFS (or ReFS) drive: on a FAT or exFAT drive, which cannot hold the mark, files are refused rather than saved unmarked.

**From the server to your PC:** select files in Explorer, then **Send To > Send to my PC (Remora)**, or run `remora-agent send <file>...`. Remora asks you where to save them. Folders are sent whole, with their subfolders, and arrive as one folder (Remora asks once for the folder); links, junctions and devices are not sent. Folders need Remora 0.1.0-beta.9 or later on the PC. If Remora is not connected, has not allowed files to your PC, or is not a paired PC (confirm the code on the server first), a short message says so.

## Install

The easy way: run Remora's setup (`remora-<version>-setup.exe`) on the server and choose **Server helper** (or `remora-<version>-setup.exe /S /COMPONENTS=helper`). It installs the helper for your user, runs `remora-agent install` and starts it; uninstalling Remora removes it again.

By hand: put `remora-agent.exe` where it should stay (for example `%LOCALAPPDATA%\Programs\Remora\`), then in that session:

```
remora-agent install
```

This creates:

- a scheduled task for **your user only** that starts the agent at logon and whenever a client reconnects to your session. It runs with your normal rights (least privilege), hidden, and is restarted up to three times if it fails;
- the shortcut **Send to my PC (Remora)** in your own SendTo folder.

`remora-agent install --dry-run` prints both without creating them; `remora-agent print-task-xml` prints only the task definition; `remora-agent status` shows whether the task is installed.

Why not the `Run` key: entries under `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` are started by Explorer, and RemoteApp sessions have no Explorer, so the agent would never start there. The scheduled task works in every kind of session. You can also start the agent by hand (`remora-agent`).

### Links

```
remora-agent register-links
```

Registers the agent (for your user, under `HKEY_CURRENT_USER`) as an app that can open HTTP and HTTPS links. Then pick **Remora Agent** for HTTP and HTTPS in *Settings > Apps > Default apps*. Windows does not let programs make themselves the default browser, so this one step is yours; an administrator can set it for all users with a default-associations XML.

When no Remora client is connected (or links are not allowed for this session), links open in the browser that was your default when you registered (it is remembered then). If none was found, the link is not opened and the log says why. Remora answers a link only after you decided there; if it has not answered within two seconds, the link counts as handed over and is not opened on the server as well.

## Uninstall

```
remora-agent uninstall
```

Removes the scheduled task, the Send To shortcut and the link registration. `--dry-run` shows what it would do. If Remora Agent was your browser, Windows asks which app to use for the next link. The key file and `Downloads\From Remora` stay; delete them by hand if you like.

## Capture probe

`remora-agent capture-probe [seconds]` measures whether this session's picture can be captured by the helper itself (a first step towards streaming it with the server's own GPU encoder, RDP-67): the display adapters and outputs the session sees, Desktop Duplication frames per second while a small square blinks at the top left, the delay from a screen update to its capture, the cost of copying a frame to the CPU, and the H.264, HEVC and AV1 encoders (hardware or software). Then it benchmarks encoding: the captured picture, scrolled 12 rows per frame so every frame changes, goes at 60 fps through each hardware encoder in low-latency mode (converted to NV12 on the GPU), or through the software H.264 encoder when there is no hardware one; per encoder it reports frames out, latency from frame to bitstream, frame and keyframe sizes and the bitrate (5 s each). It only reads and measures; nothing is sent anywhere. Run it inside a Remote Desktop session (default 10 s capture, about 15 s more for encoding). The helper is a windowed program, so in PowerShell add `| Out-Host` to wait for its output.

## Log

`%LOCALAPPDATA%\rdp-rs\logs\remora-agent.log`, at most 1 MiB plus one older file (`remora-agent.log.1`). It records starts, channel and pairing events, session events, transfer ids and sizes, and errors: never message contents, keys or links. File names appear only with `REMORA_AGENT_DEBUG=1` in the agent's environment.

## What it never does

- It never runs elevated by itself (its manifest says `asInvoker`) and never installs services or drivers. The one exception is **Improve** (or **Restore defaults**) in Remora: then it starts `remora-agent tune` through the Windows administrator prompt, which you confirm here. That process writes (or deletes) only the three graphics values above.
- It opens no network ports. Its only local endpoint is a named pipe that only your user, in your session, can open; it carries a link from `remora-agent open-url`, or file paths from `remora-agent send`, to the running agent.
- It never runs programs or commands, except starting your previous browser with a checked `http`/`https` link when Remora is not connected (directly, without a shell). Received files are only written, never opened.
- It writes received files only into `Downloads\From Remora`, never replaces a file, and sends only files you chose with Send To.
- Apart from those three graphics values after your confirmation, it never changes system settings or other users' settings. Everything else it writes is under your own `HKEY_CURRENT_USER`, your own profile folders and your own scheduled task.
- It sends nothing outside the RDP connection you already have.

## Verify on a real host

These need a Windows RDP host and a Remora client with the matching listener:

- that a standard user can create the task (logon and remote-connect triggers for themselves), and that the remote-connect trigger starts the agent in the reconnected session on a multi-session host;
- whether `WTSVirtualChannelOpenEx` blocks or fails fast when the client has no listener;
- the read semantics: one `CHANNEL_PDU_HEADER` per `ReadFile`, chunks up to `CHANNEL_CHUNK_LENGTH`, and 1 MiB writes in one `WriteFile`;
- RemoteApp detection (`rdpshell.exe` / `rdpinit.exe` in the session);
- the pairing dialog (topmost, closes when Remora rejects or disconnects), the Send To shortcut, DPAPI key storage across logons;
- client pinning end to end: first contact (both dialogs), a silent reconnect, a second Remora PC (server dialog again), `fingerprint`, `clients`, `forget-client`, `trust-client`;
- pinned clients only: after `trust-client`, with `strict on` and with the `PinnedClientsOnly` policy, an unknown Remora PC gets no window and Remora shows that the helper refused it; that the refusal message arrives before the channel closes;
- file transfer both ways, a transfer resumed after a disconnect, and the Mark-of-the-Web on received files;
- the link registration in Default apps on Windows 10, Windows 11 and Windows Server.
