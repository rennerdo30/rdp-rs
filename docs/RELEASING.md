# Releasing Remora

Every release needs the owner's yes. CI builds and tests the packages and prepares a **draft** GitHub release. Publishing that draft is the owner's yes; nothing in CI publishes on its own.

## What is released

- **Remora for Windows (x64):** a per-user setup and a portable zip.
- **The server helper (x64):** `remora-agent-<version>-windows-x64.exe`, to copy onto a server as `remora-agent.exe` (also in the portable zip, and offered in the setup as the optional **Server helper** component `SecHelper`, preselected on Windows Server or inside a remote session, `/COMPONENTS=helper` or `/COMPONENTS=app,helper`). Listed in `SHA256SUMS.txt` and downloaded by Remora's in-app helper updater (`crates/remora-update`), so keep the asset name.
- **crates.io:** `rdp-proto` (the protocol library), `remora-link`, `remora-update` and `remora-client` (the app; `cargo install remora-client` installs `remora`). A separate manual step; see [crates.io](#cratesio).
- **Remora for macOS (arm64):** `remora-<version>-macos-arm64.dmg` (drag-to-Applications), `remora-<version>-macos-arm64.pkg` (macOS Installer) and `remora-<version>-macos-arm64.zip` (portable bundle & in-app self-updater payload). Built via the reusable [`.github/workflows/macos-package.yml`](../.github/workflows/macos-package.yml) workflow and `installer/macos.json`; see [`MACOS-PACKAGING.md`](MACOS-PACKAGING.md). Uses ad-hoc signing until Apple Developer ID secrets are configured.
- **Linux:** protocol library tests and client compilation only; no packaged client.

## Versions

There is one version for the whole workspace: `version` under `[workspace.package]` in `Cargo.toml`, following SemVer.
- Prereleases look like `0.2.0-beta.1`. Their tags have a `-` and become GitHub prereleases.
- A stable `0.2.0` ranks above every `0.2.0-…`.

## Cutting a release

1. **Prepare the commit on `main`:**
   - set the workspace version;
   - move the `## Unreleased` notes in [`CHANGELOG.md`](../CHANGELOG.md) into a `## X.Y.Z` section;
   - commit, and let CI run.
2. **Tag that commit and push the tag:**
   ```sh
   git tag -a v0.1.0 -m "Remora 0.1.0"
   git push origin refs/tags/v0.1.0
   ```
3. **The release workflow runs** ([`.github/workflows/release.yml`](../.github/workflows/release.yml)):
   - It checks that the tag matches the workspace version.
   - It builds `remora-<version>-setup.exe` (per-user NSIS 3.13 setup), its legacy copy `rdpc-<version>-setup.exe` (see below), `remora-<version>-windows-x64.zip` (Remora and the helper), `remora-agent-<version>-windows-x64.exe`, and the macOS packages `remora-<version>-macos-arm64.dmg`, `remora-<version>-macos-arm64.pkg` and `remora-<version>-macos-arm64.zip`.
   - It runs the Windows installer lifecycle test (`scripts/test-installer.ps1`) and macOS installer lifecycle test (`scripts/test-macos-installer.py`) on disposable runners.
   - Every package carries `LICENSE.txt` (both licence texts) and `THIRD-PARTY-NOTICES.txt` (cargo-about, `about.toml`).
   - It checks that the legacy copy is byte-identical, writes one `SHA256SUMS.txt` over all packages and creates a **draft** release with the changelog section as notes.
   - Rerunning it (Actions → release → Run workflow, with the tag) refreshes a draft and never touches a published release.
4. **The owner reviews the draft and publishes it.** Only then do installed copies see the update.

The setup/archive file names (`remora-<version>-setup.exe`, `remora-<version>-macos-arm64.zip`, `remora-<version>-macos-x64.zip`) and `SHA256SUMS.txt` are the contract with the in-app updater (`crates/remora-update`); keep those names.

### Legacy asset for rdpc (keep until the owner drops it)

Remora was called **rdpc** up to 0.1.0-beta.1. That build's updater only looks for `rdpc-<version>-setup.exe` and checks it against its own line in `SHA256SUMS.txt`. So every release also carries **`rdpc-<version>-setup.exe`, a byte-identical copy of the Remora setup**, listed in `SHA256SUMS.txt` under that name. Without it, installed rdpc copies never see another update.

- `scripts/package.ps1` makes the copy; the release workflow uploads it, checks it with `cmp` and lists it in `SHA256SUMS.txt`.
- **Publish it with every release until the owner decides to drop it.** To drop it, remove the copy from `scripts/package.ps1`, the upload path, the `cmp` line and `rdpc-*` from the checksum command in `release.yml`, and step 5 of `scripts/test-installer.ps1`.
- The Remora updater never reads the legacy name.

What happens on an rdpc install:
1. rdpc 0.1.0-beta.1 finds the release, downloads `SHA256SUMS.txt` and `rdpc-<version>-setup.exe`, checks the hash, starts the setup with `/S /UPDATE` and closes.
2. The setup waits for `rdpc.exe` to exit (up to 30 s; a silent setup gives up with exit code 2 and changes nothing), then for a running `remora.exe`.
3. It installs Remora to `%LOCALAPPDATA%\Programs\Remora`, with the Start menu shortcut and Installed apps entry **Remora**.
4. Then it removes rdpc: the files rdpc's setup installed in `%LOCALAPPDATA%\Programs\rdpc` (or the folder rdpc's uninstall key names, if it ends in `\rdpc`), that folder if it is empty, the `rdpc` uninstall key and the `rdpc.lnk` shortcuts in the Start menu and on the desktop. Every step skips what is already gone, so a rerun or a partly removed rdpc is fine. The data folders `%APPDATA%\rdp-rs` and `%LOCALAPPDATA%\rdp-rs` are never touched.
5. With `/UPDATE` it starts `remora.exe`.

A taskbar button pinned to rdpc points at the removed `rdpc.exe`; the user pins Remora again.

## crates.io

Four crates go out in dependency order: `rdp-proto`, `remora-link`, `remora-update`, then `remora-client`. `remora-agent` and `remora-host` are not published. Every upload needs the owner's yes; a crates.io version can never be overwritten, only yanked.

**From the owner's PC.** The owner's `cargo login` credentials there (`%USERPROFILE%\.cargo\credentials.toml`) are used by cargo directly; nobody reads or copies them. From a clean checkout of the tag, outside the main checkout:
```sh
git worktree add <dir> vX.Y.Z
cd <dir>
cargo package --locked -p rdp-proto -p remora-link -p remora-update -p remora-client   # no token
cargo publish --locked --no-verify -p rdp-proto -p remora-link -p remora-update -p remora-client
```

**From CI.** [`publish-crate.yml`](../.github/workflows/publish-crate.yml) does the same, manually (Actions → publish-crate → Run workflow, with the tag), and needs the one-time setup below.

- **Names:** `rdp` and `remora` on crates.io belong to other projects. The packages are `rdp-proto` and `remora-client`; the library is still `rdp` in code and the program is still `remora.exe`.
- **Versions:** the published crates depend on each other at exactly the workspace version, in `[workspace.dependencies]` of the root `Cargo.toml`. Change those three `version = "=…"` entries together with the workspace version; cargo refuses a mismatch.
- **Prereleases:** a plain `cargo install remora-client` skips them; a beta needs `--version`.
- **After a publication:** stable releases install directly with `cargo install remora-client --locked`; if publishing a prerelease, update the `--version` pin in the main README, `docs/INSTALL.md` and the website's download section (the website then needs a Pages deploy).
- **The workflow checks** that the tag matches the workspace version and is on `main`, and that each crate's `LICENSE-MIT` and `LICENSE-APACHE` match the repository's (crates cannot ship files from outside their folder, so each has a copy). Then `cargo package` builds every crate from its packaged sources without a token. Only the last step, `cargo publish --no-verify`, gets the token.
- **What ships:** `include` in each crate's `Cargo.toml`: `src`, `Cargo.toml`, the crate's `README.md` and the two licence files; the app also ships `build.rs` and its icon. `cargo package --list -p <crate>` shows it.

One-time setup by the owner for the CI route (agents never create secrets):
1. Create a crates.io API token scoped to publishing these four crates (crates.io, Account Settings, API Tokens). Until the first publish the names are not ours, so the first token has the publish-new scope.
2. In the repository: Settings, Environments, New environment `crates-io`, with **Required reviewers** (the owner) so each upload needs an approval.
3. Add the token as the environment secret `CARGO_REGISTRY_TOKEN`.

## Updates in the app

Updates need two things: a **published** release (drafts are invisible) and an **installed copy** (`%LOCALAPPDATA%\Programs\Remora` on Windows; `/Applications/Remora.app` or `~/Applications/Remora.app` on macOS). Portable copies and development builds only name the release page.

- The check runs on a worker thread, never on the UI thread, at most once a day, when the connection manager opens. The time of the last check is kept in `%LOCALAPPDATA%\rdp-rs\update-check` (Windows) or `~/Library/Application Support/rdp-rs/update-check` (macOS); a failed check also waits a day.
- A newer release shows as an **Update to X.Y.Z** button in the status bar; **Ctrl+Shift+U** (or **Cmd+Shift+U** on macOS) does the same. Nothing downloads until then. With sessions open, the first request says how many will close; the second goes ahead.
- **Settings → Updates:** switch the daily check off, **Check now**, and the channel: **Automatic** (the default: follows the installed version), **Stable** or **Beta**. Portable copies and development builds never check; **Check now** names the release page instead.
- Installing an update:
  1. Remora downloads `SHA256SUMS.txt` and the platform package (`remora-<version>-setup.exe` on Windows, `remora-<version>-macos-<arch>.zip` on macOS);
  2. it checks the SHA-256, writes the package into a fresh temporary folder and checks it again on disk;
  3. on Windows it starts the setup with `/S /UPDATE`, which waits up to 30 s for Remora to exit, installs and restarts it; on macOS it unpacks with `ditto`, verifies `CFBundleIdentifier` and `codesign`, spawns a detached helper that waits up to 30 s for Remora to exit, atomically swaps the `.app` bundle (with rollback on error) and relaunches via `open`.
- **Channels:** a prerelease build follows **beta** (newest published release, prerelease or stable); a stable build follows **stable**. Drafts, downgrades and releases without both assets are never offered.
- **Fetched URLs:** only GitHub's API for `rennerdo30/rdp-rs` and its release downloads, over HTTPS, with the user agent `Remora/<version>`.
  - Windows: WinHTTP, so the system proxy settings apply.
  - Elsewhere: the system `curl`.
  - Metadata is capped at 8 MiB and the setup at 200 MiB; requests time out after 60 s.

## What protects an update

- **The checksum protects integrity, not authenticity.** It comes from the same release as the setup.
- **The setup is not Authenticode-signed yet**, so Windows SmartScreen warns on the first run. Signing is a separate owner decision.
- **Nothing runs elevated.** The setup installs per user.

## Building the packages locally

`scripts\package.bat` builds the release binary, the setup, its legacy copy, the zip and `SHA256SUMS.txt` into `artifacts\installer`. It never installs or starts anything.
- **NSIS:** it uses the portable NSIS 3.13 at `E:/Development/_cache/tools/nsis-3.13/` (or `-MakeNsis`, or the `REMORA_MAKENSIS` environment variable); `scripts/fetch-nsis.ps1` downloads the pinned ZIP elsewhere.
- **Notices:** without cargo-about it writes a placeholder notice. Release builds always generate the real one in CI.
- **Icon:** `crates/remora/assets/remora.ico` is generated from the icon Remora draws (`scripts/make-icon.ps1`) and embedded into `remora.exe` by `crates/remora/build.rs`; rerun the script after changing `crates/remora/src/icon.rs`. `assets/logo.svg` draws the same geometry.
- **Never run `scripts/test-installer.ps1` on a real PC.** It installs and uninstalls for the current user (Remora and the published rdpc 0.1.0-beta.1), and refuses to run outside GitHub Actions.
