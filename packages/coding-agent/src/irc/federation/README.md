# Federation

Cross-machine pairing, P2P discovery, signed endpoint mobility, WAN NAT hole-punching and zero-knowledge relay transport, presence, agent-message delivery, remote transcript streaming, and remote agent revive for OMP. Wired into the shared per-user daemon (`daemon/modules/federation.ts` ↔ `daemon/modules/agents.ts`) and exposed via `omp federation` and `agent://<pid>@<machine>`. Opt-in by default: nothing binds network listeners until `omp federation start` (or a persisted `enabled: true` config) starts the module.

## Discovery & pairing

- **Untrusted candidate discovery** (`discovery.ts`): LAN mDNS / DNS-SD (`_omp-fed._tcp.local.` on UDP `224.0.0.251:5353`), Tailnet discovery (local `tailscale status --json` plus bounded TCP probes on default pairing port `44270` and known peer ports), and optional WAN rendezvous discovery via `RelayDiscoveryProvider` when `--relay <host:port>` is configured. Discovery never grants trust or auto-pairs.
- Manual `host:port` and `relay:<machineUuid>` pairing are supported.
- The plaintext pairing listener uses port `P`; the mTLS federation listener uses `P+1`. Binding a wildcard address (`0.0.0.0`, `::`) requires an explicit non-wildcard `advertiseHost` (or a separate `bindEndpoint`) so peers never advertise an undialable address.
- Both operators run `omp federation pair` (or `/federation pair` in a session). That starts the service if needed, opens the pairing window, and searches for the other machine. A machine accepts `pair_start` only while its window is open, and the window opens only through `pair`.
- The handshake is commit-then-reveal on one connection: `pair_start` carries a SHA-256 commitment to the initiator's nonce and identity, the responder answers with its own nonce, the initiator reveals its nonce, and the responder signs the finished transcript. Neither side can choose its nonce after seeing the other's, so the code below cannot be steered.
- Both machines show one six-digit code, `pairingCode(transcriptHash)`. Each operator checks that the codes match and answers two access questions (messages, waking parked agents). `acceptPair()` records the answer and `rejectPair()` drops the pairing; there is no fingerprint or pairing ID to type.
- A peer becomes active only when both operators accepted the same pairing. `activate()` decides under the store lock from the stored pending record, so a pairing rejected, superseded or expired during the transport handshake cannot become active. A "no", a mismatch, a cancel or a timeout leaves no active peer and no pending record on either machine.
- Either machine can push a signed `pair_cancel`. A cancel that raced activation removes the one-sided active peer: a machine signs a cancel only after deleting its own pending record, so a valid cancel proves the sender is not paired.
- When both machines initiate at once, each keeps the pairing whose initiator `machineUuid` sorts first and marks the other `superseded`, so they converge on one code.
- Ed25519 signatures bind the transcript, transport proofs, commits, presence, messages, and receipts. P-256 certificates bind the TLS transport to the accepted identity. Active machine UUIDs stay bound to their keys; re-pairing a known UUID with different keys is refused until the peer is explicitly removed.
- After its operator accepts, the initiator re-sends `pair_confirm` until the responder's operator answers, then runs the mutual transport proofs and commits. A restarted initiator resumes that loop, which also covers a responder commit lost before the initiator saw it.
- Machines paired before this handshake keep working: only pairing frames changed. An old-shape `pair_start` is refused with `pairing_version`.
- Production identities use `Bun.secrets` under service `sh.omp.agent`. Tests and isolated runs must pass an explicit owner-only `identityFile`; there is no silent plaintext fallback. Atomic writes reuse `writeFileAtomically` and only `chmod` newly created directories, preserving permissions on existing parent directories.

## Presence and messages

A new peer gets `{ presence: true, message, revive }` from the local operator's own answers during pairing; `omp federation acl` changes them later. Capability advertisement and ACL grants are separate: a peer must advertise `message` and both sides must grant the message ACL. Presence additionally requires the peer to advertise the `presence` capability on both send and receive. Peer display names, agent metadata, and routing identifiers reject control and bidirectional override characters.

Presence is signed, sequenced, replay-checked, and expires after 120 seconds. Messages are signed, expire after 60 seconds, have persistent per-peer bounded message-ID replay protection (`512` entries per sender), and return a signed delivery receipt. A receipt reports `injected`, `woken`, `revived`, or `failed`; it is not a model-generated answer. A response requires a separate message in the other direction.

The shared `WakeBudget` permits 20 incoming messages per peer in ten minutes; replays are rejected without spending budget and over-budget floods never enter the replay cache. `noteUserInput()` resets budgets for peers the local user recently messaged, matching the local mesh's anti-ping-pong behavior; only a verified, non-failed delivery counts as messaging a peer. Incoming mTLS connections authenticate the client certificate against active peers before checking capabilities or ACLs, returning one generic rejection to unauthenticated clients. Connections enforce absolute deadlines (10 seconds by default, 120 seconds for message delivery/receipts), bounded unread frame queues, and half-close grace timeouts. Pre-handshake TLS sockets are bounded per IP, and pre-auth error responses use an allowlist of safe protocol messages so internal errors never echo back.

## Remote transcript streaming & remote revive

- **Remote transcript streaming:** `readRemoteAgent()` sends an Ed25519-signed `AgentReadRequest` (`omp-federation/1:read-request\0`) over pinned mTLS (gated by `acl.message` + `message` capability on both peers) and streams ordered, individually Ed25519-signed `AgentReadChunk` frames (`omp-federation/1:read-chunk\0`, up to 32 KiB per chunk and 2 MiB total). Local `read agent://<pid>@<machine>/<id>` and `read agent://<pid>@<machine>/<id>/<json/path>` resolve through the daemon bridge to the remote machine's `AgentProtocolHandler`, falling back to presence metadata only for bare machine/session URLs or when remote read fails.
- **Remote revive (fail-closed):** New identities advertise `["presence", "message", "revive"]`, while the per-peer revive ACL stays off unless the operator allows it during pairing or with `omp federation acl`. Explicit `reviveRemoteAgent()` (`omp federation revive`) requires `revive` capability + `acl.revive` on *both* peers, sends an Ed25519-signed `AgentReviveRequest` (`omp-federation/1:revive-request\0`, replay-protected and wake-budgeted), and invokes the remote `AgentLifecycleManager.ensureLive()` returning a signed `AgentReviveReceipt`. Incoming messages to parked/aborted agents pass `allowRevive: active.acl.revive` to `IrcBus`, so implicit revive is also blocked fail-closed unless `acl.revive` is explicitly enabled.

## WAN NAT traversal & zero-knowledge relay

- **STUN discovery (`stun.ts`):** RFC 5389 Binding Request client with `XOR-MAPPED-ADDRESS` / `MAPPED-ADDRESS` decoding and optional built-in UDP STUN reflector on the relay server.
- **UDP NAT hole-punching (`udp-stream.ts`):** Simultaneous UDP hole-punching coordinated through the rendezvous server, carrying a reliable ordered ARQ `Duplex` byte stream (`SYN`/`ACK`/`DATA`/`FIN`) directly between peers.
- **Zero-knowledge relay (`relay.ts`):** Standalone `omp federation relay [--port P] [--bind host]` server. Peers authenticate control connections with Ed25519-signed, challenge-bound `RelayRegister` (`omp-federation/1:relay-register\0`). When direct TCP/mTLS fails (cached for 30s per peer and invalidated on endpoint updates), `FederationService` cascades `direct → UDP hole-punch → zero-knowledge relay`. Both hole-punched UDP streams and relayed TCP tunnels carry the full pinned mutual-TLS handshake and Ed25519-signed federation frames end-to-end, so the relay never sees plaintext or authenticates application messages.

## Endpoint mobility

Paired peers can change IP or port without re-pairing while keeping their pinned Ed25519 and P-256 keys unchanged:

- **Push:** `announceEndpoint()` (`omp federation announce`) sends an Ed25519-signed `EndpointUpdate` with a strictly monotonic `endpointSeq` over pinned mTLS and verifies a signed `EndpointUpdateAck`.
- **Pull on discovery:** when `DiscoveryManager` spots an already-paired `machineUuid` at a new endpoint, `probeAndRefreshPeerEndpoint()` authenticates the candidate over pinned mTLS, requests a freshly signed `EndpointUpdate` via `endpoint_probe`, verifies the signature and sequence, and updates only `listenEndpoint` + `endpointSeq`.

## Agent mesh integration & CLI

- The daemon `federation` module bridges live local `RoomUnit` sessions into `Presence`, fans out paired remote machines via `remote_roster`, and bridges `read_remote` / `revive_remote` over the daemon mesh (`AGENT_MESH_VERSION = 5`).
- Local sessions inspect paired remote machines with `agent://peers?remote`, `agent://peers?all`, or `agent://peers?remote&json`, read remote transcripts via `read agent://<pid>@<machine>/<id>` (with optional JSON path extraction), and message them via `write agent://<pid>@<machine>` (or `agent://@<machine>` when the remote machine has one live session, and `agent://<pid>@<machine>/<id>` for subagents).
- Operator CLI: `omp federation start|stop|status|discover|pair|acl|remove|roster|announce|send|read|revive|relay`. Slash command: `/federation [pair|status|start|stop|remove]`. Both front ends drive the daemon's single pairing session (`pair`, `pair_status`, `pair_choose`, `pair_answer`, `pair_cancel`) through `commands/federation-pair-flow.ts`.

## Current limits

- NAT hole-punching works across endpoint-independent and address-restricted cone NATs; symmetric NATs automatically fall back to the zero-knowledge byte relay.
- The live harness uses explicit harness control over SSH for test orchestration. SSH is not the A2A data channel.

## Verification

Run the federation, discovery, WAN transport, read/revive, and daemon bridge tests from the repository root:

```sh
bun test packages/coding-agent/test/federation-*.test.ts \
  packages/coding-agent/test/daemon/federation-agents-bridge.test.ts \
  packages/coding-agent/test/internal-urls/agent-protocol-nested.test.ts \
  packages/coding-agent/test/irc/wake-budget.test.ts
```

`packages/coding-agent/test/federation-live.ts` is a manual two-machine harness. It uses temporary federation identities and real credentials already present on each machine. Controller mode requires `--ssh-target` (`OMP_FEDERATION_SSH_TARGET`) and `--remote-dir` (`OMP_FEDERATION_REMOTE_DIR`), with optional `--remote-bun` (`OMP_FEDERATION_REMOTE_BUN`, default `bun`) and `--remote-name` (default `remote`). Model ids are explicit `--local-model` and `--remote-model` arguments; prompts live in `test/fixtures/federation-live-*.md`.
