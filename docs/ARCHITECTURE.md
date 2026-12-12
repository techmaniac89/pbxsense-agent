# How PBXSense Agent works

One Agent monitors one phone system. It polls the PBX on a schedule shared
by all connected clients. Adding another phone viewing the same snapshot
doesn't start another PBX polling loop.

## From PBX to app

1. [Connectors](CONNECTORS.md) translate vendor responses into a
   `PbxSnapshot` containing calls, endpoints, queues and source status.
2. `HistoryCollector` merges local files for Asterisk, Grandstream and CUCM.
   FreeSWITCH and Yeastar manage their own history. Live polling defaults to
   one second and history polling to 30 seconds.
3. `SignalCollector` tracks changes over time. Confirmation windows prevent
   brief registration changes from triggering an outage. When evidence is
   missing, the Agent can report an unknown state.
4. `SnapshotRuntime` serializes collection and publishes the result.
   `GET /home` returns the current view. `WS /live` starts with a snapshot,
   then sends changes and quiet-period heartbeats.

A reachable PBX can still have an unavailable data source. Check
`/health/ready` for polling readiness and the protected Diagnostics page
for individual sources. [Troubleshoot missing data](TROUBLESHOOTING.md).

## Access and storage

| Component | Responsibility |
| --- | --- |
| Administrator browser | Authorizes other browsers, pairs phones and manages endpoint roles. |
| Paired phone | Uses its own credential for snapshots, diagnostics, recordings and its push registration. |
| Agent data directory | Persists encrypted credentials and relay identity, endpoint roles, last activity and daily evidence. |
| Optional relay | Receives outbound Agent requests, delivers push events and stores encrypted snapshots for enabled phones. |

A local connection uses HTTPS and WSS for release apps. The Agent supplies
recordings through authenticated requests. Phone clients never need the
PBX management password. [Security boundaries](SECURITY.md).

## Remote monitoring

The Agent signs requests with its installation identity. For encrypted
remote access, each paired phone supplies a public key. The Agent encrypts
a separate snapshot for each recipient. Push notifications use a separate
delivery path with a bounded persistent queue. Heartbeats use an independent
connection so queued updates cannot delay the start of a heartbeat request.

## Operations

Keep the data directory and its encryption key together during upgrades.
The daily ledger uses SQLite to persist observations and deduplicate events
across restarts. Gaps in coverage can suppress daily summaries even after
the live connection recovers.

[Configuration](CONFIGURATION.md) · [Development and runtime contracts](DEVELOPMENT.md)
