# Federation vertical slice

Experimental cross-machine pairing, presence, and agent-message delivery for OMP. This directory is a library and test harness, not yet a daemon module or CLI feature. Nothing starts listeners unless an embedding explicitly creates and starts `FederationService`.

## Pairing

- Discovery is manual. The initiator needs the responder's `host:port`; there is no mDNS, broadcast, libp2p, or directory service.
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

## Current limits

- No automatic discovery, daemon/CLI wiring, or production address integration with `agent://<pid>`.
- No remote revive implementation.
- Active peer endpoints are persisted; changing a machine's listen endpoint requires re-pairing.
- The live harness uses fixed test recipient IDs and explicit harness control over SSH. SSH is not the A2A data channel.

## Verification

Run the contract tests from the repository root:

```sh
bun test packages/coding-agent/test/federation-protocol.test.ts \
  packages/coding-agent/test/federation-identity-store.test.ts \
  packages/coding-agent/test/federation-service.test.ts \
  packages/coding-agent/test/federation-wire-hardening.test.ts \
  packages/coding-agent/test/federation-pairing-lifecycle.test.ts \
  packages/coding-agent/test/irc/wake-budget.test.ts
```

`packages/coding-agent/test/federation-live.ts` is a manual two-machine harness. It uses temporary federation identities and real credentials already present on each machine. Controller mode requires `--ssh-target` (`OMP_FEDERATION_SSH_TARGET`) and `--remote-dir` (`OMP_FEDERATION_REMOTE_DIR`), with optional `--remote-bun` (`OMP_FEDERATION_REMOTE_BUN`, default `bun`) and `--remote-name` (default `remote`). Model ids are explicit `--local-model` and `--remote-model` arguments; prompts live in `test/fixtures/federation-live-*.md`.
