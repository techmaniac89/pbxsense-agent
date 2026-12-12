# PBXSense Agent changelog

Selected changes for operators. See [GitHub Releases](https://github.com/techmaniac89/pbxsense-agent/releases) for packages, checksums and full release notes.

## 0.6.65-beta

- Include the MPL 2.0 license in Agent distributions. The hosted relay backend now lives separately; pairing and relay settings are unchanged.

## 0.6.64-beta

- Refreshing a pending relay QR reuses its app credential and original expiry.
- Expired pending credentials are discarded before device synchronization.
- If a credential update fails to save, the previous state stays active. Check storage and retry failed removals.
- Incomplete voicemail history suppresses voicemail-free streaks.

## 0.6.63-beta

- Administrator sessions expire after eight hours. [Authorize your browser again](docs/INSTALL.md#authorize-a-new-pc) after upgrading from earlier builds.
- Recording delivery validates the opened file and supports byte ranges.
- Device removal runs off the event loop. Voicemail scanning has bounded reads.
- Daily summaries reload on Windows. The Agent reports unreadable relay identity files.

## Earlier Breeze milestones

- **0.6.51-beta** — Persistent endpoint role choices for phones and trunks.
- **0.6.42-beta** — Local PBX path discovery and runtime capability checks.
- **0.6.40-beta** — Optional trusted-LAN HTTP for browser authorization.
- **0.6.39-beta** — Persistent daily evidence for Moments.
- **0.6.38-beta** — Individual app credentials and single-use browser setup.
