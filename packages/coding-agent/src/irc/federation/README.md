# Federation

Cross-machine pairing, P2P discovery, signed endpoint mobility, presence, and agent-message delivery for OMP. Wired into the shared per-user daemon (`daemon/modules/federation.ts` ↔ `daemon/modules/agents.ts`) and exposed via `omp federation` and `agent://<pid>@<machine>`. Opt-in by default: nothing binds network listeners until `omp federation start` (or a persisted `enabled: true` config) starts the module.

## Discovery & pairing

- **Untrusted candidate discovery** (`discovery.ts`): LAN mDNS / DNS-SD (`_omp-fed._tcp.local.` on UDP `224.0.0.251:5353`) and Tailnet discovery (local `tailscale status --json` plus bounded TCP probes on default pairing port `44270` and known peer ports). Discovery never grants trust or auto-pairs.
- Manual `host:port` pairing remains supported.
- The plaintext pairing listener uses port `P`; the mTLS federation listener uses `P+1`. Binding a wildcard address (`0.0.0.0`, `::`) requires an explicit non-wildcard `advertiseHost` (or a separate `bindEndpoint`) so peers never advertise an undialable address.
- The responder must call `openPairingWindow()` before accepting `PairStart`.
- `requestPair()` returns a full 256-bit transcript fingerprint. Both operators must call `approve()` with that exact fingerprint, then the initiator calls `confirmPair()`.
- Ed25519 signatures bind the transcript, transport proofs, commits, presence, messages, and receipts. P-256 certificates bind the TLS transport to the approved identity. Active machine UUIDs stay bound to their keys; re-pairing a known UUID with different keys is refused until the peer is explicitly removed.
- If the responder activates and its commit is lost before the initiator sees it, retrying `confirmPair()` replays the mutual transport handshake against the active pairing without resetting ACLs or `pairedAt`.
- Production identities use `Bun.secrets` under service `sh.omp.agent`. Tests and isolated runs must pass an explicit owner-only `identityFile`; there is no silent plaintext fallback. Atomic writes reuse `writeFileAtomically` and only `chmod` newly created directories, preserving permissions on existing parent directories.

## Presence and messages

New peers start with `{ presence: true, message: false, revive: false }`. Capability advertisement and ACL grants are separate: a peer must advertise `message` and both sides must explicitly grant the message ACL. Presence additionally requires the peer to advertise the `presence` capability on both send and receive. Peer display names, agent metadata, and routing identifiers reject control and bidirectional override characters.

Presence is signed, sequenced, replay-checked, and expires after 120 seconds. Messages are signed, expire after 60 seconds, have persistent per-peer bounded message-ID replay protection (`512` entries per sender), and return a signed delivery receipt. A receipt reports `injected`, `woken`, `revived`, or `failed`; it is not a model-generated answer. A response requires a separate message in the other direction.

The shared `WakeBudget` permits 20 incoming messages per peer in ten minutes; replays are rejected without spending budget and over-budget floods never enter the replay cache. `noteUserInput()` resets budgets for peers the local user recently messaged, matching the local mesh's anti-ping-pong behavior; only a verified, non-failed delivery counts as messaging a peer. Incoming mTLS connections authenticate the client certificate against active peers before checking capabilities or ACLs, returning one generic rejection to unauthenticated clients. Connections enforce absolute deadlines (10 seconds by default, 120 seconds for message delivery/receipts), bounded unread frame queues, and half-close grace timeouts. Pre-handshake TLS sockets are bounded per IP, and pre-auth error responses use an allowlist of safe protocol messages so internal errors never echo back.

## Endpoint mobility

Paired peers can change IP or port without re-pairing while keeping their pinned Ed25519 and P-256 keys unchanged:

- **Push:** `announceEndpoint()` (`omp federation announce`) sends an Ed25519-signed `EndpointUpdate` with a strictly monotonic `endpointSeq` over pinned mTLS and verifies a signed `EndpointUpdateAck`.
- **Pull on discovery:** when `DiscoveryManager` spots an already-paired `machineUuid` at a new endpoint, `probeAndRefreshPeerEndpoint()` authenticates the candidate over pinned mTLS, requests a freshly signed `EndpointUpdate` via `endpoint_probe`, verifies the signature and sequence, and updates only `listenEndpoint` + `endpointSeq`.

## Agent mesh integration & CLI

- The daemon `federation` module bridges live local `RoomUnit` sessions into `Presence` and fans out paired remote machines to local OMP sessions via `remote_roster` (`AGENT_MESH_VERSION = 4`).
- Local sessions inspect paired remote machines with `agent://peers?remote`, `agent://peers?all`, or `agent://peers?remote&json`, and message them via `write agent://<pid>@<machine>` (or `agent://@<machine>` when the remote machine has one live session, and `agent://<pid>@<machine>/<id>` for subagents).
- Operator CLI: `omp federation start|stop|status|discover|window|pending|pair|approve|confirm|acl|remove|roster|announce|send`.

## Current limits

- No WAN NAT traversal / hole-punching / relay transport (LAN mDNS and Tailnet only).
- No remote revive or remote transcript streaming (`read agent://<pid>@<machine>` returns advertised presence/status metadata only).
- The live harness uses explicit harness control over SSH for test orchestration. SSH is not the A2A data channel.

## Verification

Run the federation, discovery, and daemon bridge tests from the repository root:

```sh
bun test packages/coding-agent/test/federation-*.test.ts \
  packages/coding-agent/test/daemon/federation-agents-bridge.test.ts \
  packages/coding-agent/test/internal-urls/agent-protocol-nested.test.ts \
  packages/coding-agent/test/irc/wake-budget.test.ts
```

`packages/coding-agent/test/federation-live.ts` is a manual two-machine harness. It uses temporary federation identities and real credentials already present on each machine. Controller mode requires `--ssh-target` (`OMP_FEDERATION_SSH_TARGET`) and `--remote-dir` (`OMP_FEDERATION_REMOTE_DIR`), with optional `--remote-bun` (`OMP_FEDERATION_REMOTE_BUN`, default `bun`) and `--remote-name` (default `remote`). Model ids are explicit `--local-model` and `--remote-model` arguments; prompts live in `test/fixtures/federation-live-*.md`.
