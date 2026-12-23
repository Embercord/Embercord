# Embercord

Embercord is an open-source Rust-native mod for Discord Phoenix. The goal is to
let you choose plugins and configure them in Discord while keeping resource use low.

**Experimental preview** · This branch contains the Windows client source and
the Experimental installer. Public downloads require a publisher-signed
release. Check the release page for availability before installing.

[Website](https://embercord.dev/) · [Plugin previews](https://embercord.dev/plugins/) ·
[Downloads](https://embercord.dev/download/) · [Releases](https://github.com/Embercord/Embercord/releases) ·
[Discord](https://discord.gg/SstR8959v8)

## Platforms

We’re focusing on Windows first. We plan to work on Linux once we’re happy with the Windows version. There’s no Linux release date yet.

## Release channels

Releases currently ship on [Experimental](https://github.com/Embercord/Embercord/tree/experimental).
Stable comes later on the [main branch](https://github.com/Embercord/Embercord/tree/main). Beta follows once Stable exists.
Check the release notes for supported Discord builds and included plugins.

## First Experimental plugin set

The first build targets Discord Phoenix 2.0.101989 on Windows x64. You can
manage the following 16 plugins under **Settings → Embercord → Plugins**.

| Area | Plugins |
| --- | --- |
| Messages | LinkInspector, MessageClickActions, NoReplyMention, NoTypingAnimation, SendTimestamps |
| Media | FixImagesQuality, ImageZoom |
| Profiles and servers | AlwaysExpandRoles, GameActivityToggle, ServerInfo |
| Navigation and alerts | NoF1, PinDMs, ReadAllNotificationsButton, RelationshipNotifier, VoiceChatDoubleClick |
| Privacy | NoTrack |

MessageClickActions supports double-click to edit or reply. Backspace-click
deletion is deferred. Themes, custom CSS, cloud sync and backup and restore
are works in progress. For timestamps, use the calendar beside the composer.
Choose your local date and time or select **Type instead**, then check the
preview. **Insert** places the timestamp in your draft.

## Install, update or recover

1. Download Embercord Setup from the official release page. Select the Windows x64 installation of Discord Phoenix.
2. Choose **Install Embercord Experimental**. Setup checks the signed package against your Discord build.
3. Save any draft, finish calls and close Discord when convenient. Open Discord using the shortcut managed by Setup. Leave the installed Embercord folder in place.
4. Go to **Settings → Embercord → Plugins**. A switch saves your choice. When a card requests a restart, close and reopen Discord once after you finish making changes.

Open **Settings → Embercord → Updater** to see the installed build and Experimental channel. **Manual** checks only when you choose **Check for updates**. **Notify only** checks in the background and lets you choose **Download update**. **Automatic** also stages compatible signed updates. Choose **Restart Discord** when ready or dismiss the notice and reopen Discord later. If closing the window leaves Discord in the tray, quit it from the tray and use the Embercord shortcut.

Your update mode applies to all accounts on this Windows installation. Changing accounts cancels the old account’s pending checks and clears its offers. A dismissed restart remains available from the Updater page.

Setup also offers **Check for an Experimental update**. If Embercord pauses after a Discord update, you can continue in plain Discord while you wait for a compatible release.

Setup adds **Embercord** to your Start menu and keeps existing supported Discord shortcuts in place. It adds no desktop icon. A Discord update can replace a shortcut. If Discord opens without Embercord, exit Discord when convenient and open **Embercord** from Start. Choose **Repair launcher/Setup** in Setup to reconnect supported shortcuts. Setup keeps custom targets and later edits intact. Launching the Discord executable directly can open plain Discord.

For damaged program files, use **Repair client files** or **Repair launcher/Setup** as appropriate. **Uninstall Embercord** removes owned program files and keeps your preferences. Keep a separate copy of your settings before changing installations.

## Privacy and network requests

The updater uses Manual mode by default. Checking for updates requests a shared release list from embercord.dev. Setup, repair and update downloads fetch signed release files. The updater does not include your Discord ID, messages, plugin list, cookies or an installation identifier in these requests. A server receiving a request can see your IP address and the time of the request. Requests are plain HTTPS downloads with the user agent `Embercord`. Cookies and sign-in are turned off. Embercord follows a redirect only when it stays on HTTPS, so a download can be served from Embercord's release files on GitHub ([Embercord/UpdateService](https://github.com/Embercord/UpdateService)). GitHub then receives that request. The Setup download on the website comes from [Embercord/Installer](https://github.com/Embercord/Installer) on GitHub.

Embercord has no telemetry. It keeps your settings in `%APPDATA%\Embercord\profile.json`, with small status files in the same folder, and its program files in `%LOCALAPPDATA%\Embercord`. These files stay on your PC. Cloud sync is unavailable, so your settings are not uploaded.

Server Info can load icons, banners and avatars from cdn.discordapp.com. Message Logger can load avatars and server tag badges from the same address. These image addresses can contain server and user IDs. Other plugins can change which images Discord loads, including original-resolution attachments.

NoTrack is on by default and blocks Discord analytics, metrics and crash reports in the Embercord client process. You can turn the plugin off under **Settings → Embercord → Plugins**. Open **Settings → Embercord → Privacy · NoTrack** to choose each block separately: **Block Discord analytics**, **Allow badge progress when possible**, **Block Discord metrics** and **Block crash reports**. All four are on by default. Restart Discord after changing them. With **Allow badge progress when possible** on, the default policy allows game launches, game activity heartbeats and outgoing stream events for badges when they can be separated. If the sender can only handle a whole analytics batch, NoTrack rejects that batch. Turning the badge option off requests full blocking for every batch. **Full blocking also stops progress on badges that depend on those events.** Turning off **Block Discord analytics** preserves your badge choice and disables its switch.

NoTrack attaches only when it recognises your Discord build. After a Discord update, a block that no longer matches stays off, Discord keeps working, and the Privacy card says which state you are in until a compatible Embercord release arrives. The launcher also stops crash-report settings inherited from other programs from reaching the Embercord client process. Keep private details out of bug reports. The [privacy FAQ](https://embercord.dev/support/#privacy) explains update traffic and the website’s use of browser storage.

## Antivirus scans

Embercord isn't code signed yet, so some antivirus tools flag the launcher. Each release lists its VirusTotal results for the installer, the launcher and Embercord itself in the [release notes](https://github.com/Embercord/UpdateService/releases).

We encourage you to read the code yourself before running any of it. If it helps, use an AI tool to skim over it.

## Build locally

Use PowerShell 7, Python 3.11 or newer, the Rust MSVC toolchain and the
Visual Studio C++ build tools with a Windows SDK. From the repository root run

```powershell
./scripts/build.ps1 -Release
```

The build runs the workspace tests and creates the optimized Experimental
installer in `dist/EmbercordSetup.exe`. The same directory contains the
runtime, launcher, checksum list, licenses and corresponding source archive.
The installer checks packages using the Experimental public key embedded at build time.
Windows code signing is off. Obtain Setup only from the official release page.
Local builds have no production feed or publisher trust by default. To reproduce a configured
build, set `EMBERCORD_PUBLISHER_FEED_URL` to `https://embercord.dev/releases/experimental/manifest.envelope.json`
and `EMBERCORD_PUBLISHER_TRUST_JSON` to the contents of `catalog/experimental/public-trust.json`
before building. Only public key material is required.
Official client startup requires an authenticated package and a supported
Discord build. See [Third-party notices](THIRD_PARTY_NOTICES.md).

## Help and contributions

- [Report a bug](https://github.com/Embercord/Embercord/issues/new?template=bug_report.yml) or [suggest a feature](https://github.com/Embercord/Embercord/issues/new?template=feature_request.yml).
- [Request a plugin](https://github.com/Embercord/Embercord/issues/new?template=plugin_request.yml) or [submit a working plugin for review](https://github.com/Embercord/Embercord/issues/new?template=plugin_proposal.yml).
- Read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a pull request.
- Send [security and privacy reports](SECURITY.md) privately to [support@embercord.dev](mailto:support@embercord.dev).

Embercord is independent of Discord. See [LICENSE](LICENSE) and [COPYRIGHT](COPYRIGHT).
