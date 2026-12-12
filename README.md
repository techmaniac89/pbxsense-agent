# <img src="docs/beacon.svg" alt="" width="32"> PBXSense Agent

[![Release](https://img.shields.io/github/v/release/techmaniac89/pbxsense-agent?include_prereleases)](https://github.com/techmaniac89/pbxsense-agent/releases)
[![Test and package](https://github.com/techmaniac89/pbxsense-agent/actions/workflows/release-agent.yml/badge.svg?branch=main)](https://github.com/techmaniac89/pbxsense-agent/actions/workflows/release-agent.yml)
[![Security checks](https://github.com/techmaniac89/pbxsense-agent/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/techmaniac89/pbxsense-agent/actions/workflows/security.yml)

Monitor calls, phones, trunks and queues from the PBXSense app. The Agent runs
on a Linux host near your phone system and keeps PBX credentials on that host.
It can also read call history, voicemail metadata and recordings where your
connector and permissions allow.

The current Agent release is `0.6.65-beta` on the **Breeze** channel.
Use this beta for controlled evaluation. [Read the release notes](CHANGELOG.md).

[Quick start](#quick-start) · [Pair a phone](#pair-a-phone) ·
[Documentation](#documentation) · [Get help](SUPPORT.md)

## Supported systems

| Your phone system | Select in setup | What to prepare |
| --- | --- | --- |
| Asterisk, FreePBX, Issabel, VitalPBX | [Asterisk](docs/INSTALL.md#asterisk-install-notes) | Restricted AMI account. Optional CDR, voicemail and recording files. |
| FreeSWITCH, FusionPBX | [FreeSWITCH](docs/INSTALL.md#freeswitch-install-notes) | Event Socket access. Optional JSON CDR and voicemail directories. |
| Grandstream UCM, SoftwareUCM | [Grandstream](docs/INSTALL.md#grandstream-ucm--softwareucm) | Restricted AMI access. History depends on firmware and accessible exports. |
| Yeastar P-Series | [Yeastar](docs/INSTALL.md#yeastar-p-series-install-notes) | OpenAPI client ID, secret and API permissions. |
| Cisco Unified Communications Manager | [CUCM](docs/INSTALL.md#cisco-cucm-install-notes) | AXL and RIS credentials. Live calls require the optional JTAPI bridge. Trunk health is experimental. |

For a preview without a PBX, [run the mock connector](docs/DEVELOPMENT.md#local-setup).

## Quick start

Choose a Linux host that can reach the PBX. Keep the Agent on a trusted LAN
or VPN. Direct connections from release builds of the mobile app require a
trusted HTTPS endpoint with WebSocket support.

Already installed? [Back up your configuration and state before upgrading](docs/INSTALL.md#upgrading).

Run these commands in Bash on Linux from a writable directory. They create a
fresh directory, verify the selected archive against its release checksum and
extract the files there. Stop if any command fails.

```bash
archive=PBXSenseAgent-0.6.65-beta-linux-source-installer.tar.gz
release=https://github.com/techmaniac89/pbxsense-agent/releases/download/agent-v0.6.65-beta
mkdir pbxsense-agent &&
cd pbxsense-agent &&
curl -fLO "$release/$archive" &&
curl -fLO "$release/SHA256SUMS.txt" &&
awk -v file="$archive" '$2 == file {print}' SHA256SUMS.txt | sha256sum --check - &&
tar -xzf "$archive"
```

### Linux service

For Debian, Ubuntu or Raspberry Pi OS, run

```bash
sudo sh ./scripts/install_debian.sh
```

For Fedora, RHEL, Rocky Linux or AlmaLinux, run

```bash
sudo sh ./scripts/install_fedora.sh
```

Choose manual setup if your PBX runs on another machine.

### Docker Compose

With Docker Engine and the Compose plugin installed, run the wizard from
the extracted directory as a user with Docker access.

```bash
sh ./scripts/setup_docker.sh
```

The wizard saves configuration in a sibling `pbxsense-config/.env` and uses
named volumes for Agent data. [Review Docker mounts](docs/INSTALL.md#docker-compose-install).

### Check the first poll

For the default local HTTP listener, run this on the Agent host.

```bash
curl -fsS http://127.0.0.1:8765/health/ready
```

Expect HTTP 200 and `"status":"ready"` after a successful PBX poll. For native
TLS, use the HTTPS hostname on your certificate. If readiness stays at 503,
[check the service and connector](docs/TROUBLESHOOTING.md#service-health).

## Pair a phone

1. Open the private setup link printed by the installer within 15 minutes.
   For a remote server, follow [browser authorization](docs/INSTALL.md#authorize-a-new-pc).
2. Check **PBX capabilities**. Open **Diagnostics** for any missing source.
3. Configure [HTTPS for direct app access](docs/INSTALL.md#linux-service-install).
   Open **Pair app** on the authorized Agent page and scan the QR with PBXSense.
4. Make a test call and check the app. If you enabled history, confirm the
   completed call appears after the next history poll.

The administrator session lasts eight hours. Each phone has its own credential.
Keep setup links and pairing codes private.

![Agent administrator page with the mock PBX connected and all five capabilities available](docs/agent-status.png)

*The Agent status page using synthetic data from the mock connector.*

## How it works

```mermaid
flowchart LR
    PBX[Phone system] -->|Observations| Agent[PBXSense Agent]
    Agent -->|HTTPS and WSS| App[PBXSense app]
    Agent -->|Optional encrypted snapshots| Relay[Internet Relay]
    Relay -->|Encrypted snapshots| App
```

Local monitoring works without the relay. The optional relay supports remote
snapshots and push notifications. Review [security and data handling](docs/SECURITY.md)
before enabling remote access. Keep PBX management ports private.

## Documentation

| I want to… | Guide |
| --- | --- |
| Install, upgrade or remove the Agent | [Installation](docs/INSTALL.md) |
| Understand what my PBX can report | [Connectors](docs/CONNECTORS.md) |
| Configure polling, history, TLS or relay settings | [Configuration](docs/CONFIGURATION.md) |
| Diagnose an offline PBX or missing calls | [Troubleshooting](docs/TROUBLESHOOTING.md) |
| Understand the data flow | [Architecture](docs/ARCHITECTURE.md) |
| Run tests or extend a connector | [Development](docs/DEVELOPMENT.md) · [Contributing](CONTRIBUTING.md) |

## Support

[Get support](SUPPORT.md) or [report a security issue privately](docs/SECURITY.md#report-a-vulnerability).
Remove customer data and credentials from every report.

## License

PBXSense Agent, including its connectors, installers, documentation and relay client,
is licensed under the [Mozilla Public License 2.0](LICENSE) unless noted otherwise.
[Source code](https://github.com/techmaniac89/pbxsense-agent) is available by release tag.
The hosted relay backend and mobile app are separate and are not covered by this grant.
Third-party components retain their own licenses. No trademark rights are granted.
