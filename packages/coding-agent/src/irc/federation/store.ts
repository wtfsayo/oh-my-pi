import * as path from "node:path";
import { withFileLock } from "@oh-my-pi/pi-utils";
import type { PairIdentity, PairTranscript, Presence } from "./protocol";
import { assertAdvertisableEndpoint, fingerprintsEqual, machineAliasSlug, PENDING_TTL_MS } from "./protocol";
import { ensurePrivateDirectory, readJsonFile, writeJsonAtomic } from "./persistence";

export interface PendingPeer {
	pairingId: string;
	transcript: PairTranscript;
	transcriptHash: string;
	role: "initiator" | "responder";
	createdAt: number;
	expiresAt: number;
	/** The local operator's answer; activation grants exactly these capabilities beside presence. */
	accepted?: PairAccess;
	/** Transient transport/commit fields are deliberately reset when the store is opened. */
	transportVerified: boolean;
	commitReceived: boolean;
	challenge?: string;
	localConfirmSent: boolean;
	remoteConfirmReceived: boolean;
}

export interface PeerAcl {
	presence: boolean;
	message: boolean;
	revive: boolean;
}

/** What the local operator lets a newly paired machine do; presence is always granted. */
export interface PairAccess {
	message: boolean;
	revive: boolean;
}

export interface CreatedPending {
	pending: PendingPeer;
	/** Pairings with the same peer that lost the tie-break, each with the pairing that replaced it. */
	superseded: Array<{ pairingId: string; by: string }>;
}

export interface ActivePeer {
	machineUuid: string;
	identity: PairIdentity;
	transcriptHash: string;
	/** Absent on peers activated before pairing IDs were recorded. */
	pairingId?: string;
	pairedAt: number;
	acl: PeerAcl;
	lastPresence?: Presence;
	lastSeenAt?: number;
	/** Highest accepted signed endpoint update sequence number for this peer. */
	endpointSeq?: number;
}

interface ReplayEntry {
	bootstrapEpoch: number;
	presenceSeq: number;
}

interface PersistedState {
	version: 1;
	pending: PendingPeer[];
	active: ActivePeer[];
	replay: Record<string, ReplayEntry>;
	/** Pairing ID -> expiry; single-use IDs are forgotten after the pending TTL. */
	seenPairingIds: Record<string, number>;
	seenMessages: Record<string, number>;
	bootstrapEpoch: number;
	/** Monotonic local sequence counter for signed endpoint mobility updates. */
	endpointSeq?: number;
}

/** Fail-closed bound on remembered pairing IDs, mirroring the message replay cache. */
export const MAX_SEEN_PAIRING_IDS = 4096;

/** Fail-closed bound on remembered message IDs per sender, so one peer cannot exhaust another's cache. */
export const MAX_SEEN_MESSAGES_PER_PEER = 512;

/**
 * Migrate legacy persisted shapes (the v1 pairing-ID list had no expiry) and
 * drop expired replay entries. Runs on every load, including `#mutate` reloads.
 */
function migrateReplayState(state: PersistedState, now: number): void {
	const seenPairingIds: Record<string, number> = {};
	const raw = state.seenPairingIds as Record<string, number> | string[] | undefined;
	if (Array.isArray(raw)) {
		for (const pairingId of raw) {
			if (typeof pairingId === "string") seenPairingIds[pairingId] = now + PENDING_TTL_MS;
		}
	} else if (raw) {
		Object.assign(seenPairingIds, raw);
	}
	for (const [pairingId, expiresAt] of Object.entries(seenPairingIds)) {
		if (expiresAt <= now) delete seenPairingIds[pairingId];
	}
	state.seenPairingIds = seenPairingIds;
	state.replay ??= {};
	state.seenMessages ??= {};
	for (const [key, expiresAt] of Object.entries(state.seenMessages)) {
		if (expiresAt <= now) delete state.seenMessages[key];
	}
}

/**
 * Pending records written before the commit-then-reveal handshake carry
 * `approved`; they cannot finish under the new handshake, so every load drops
 * them, including `#mutate` reloads.
 */
function dropOldShapePending(state: PersistedState): void {
	state.pending = state.pending.filter(pending => !Object.hasOwn(pending, "approved"));
}

/** The other machine in a pending pairing. */
export function pendingPeerIdentity(pending: PendingPeer): PairIdentity {
	return pending.role === "initiator" ? pending.transcript.responder : pending.transcript.initiator;
}

/**
 * Of two pairings with the same peer, the one both machines keep: the initiator
 * whose machine UUID sorts first wins; from the same initiator, the newer wins.
 */
function preferredPending(existing: PendingPeer, incoming: PendingPeer): PendingPeer {
	const existingInitiator = existing.transcript.initiator.machineUuid;
	const incomingInitiator = incoming.transcript.initiator.machineUuid;
	if (existingInitiator === incomingInitiator) return incoming;
	return incomingInitiator < existingInitiator ? incoming : existing;
}

function resetTransient(pending: PendingPeer): PendingPeer {
	return {
		...pending,
		transportVerified: false,
		commitReceived: false,
		challenge: undefined,
	};
}

function isExpired(pending: PendingPeer, now: number): boolean {
	return pending.expiresAt <= now;
}

export function samePeerKeys(left: PairIdentity, right: PairIdentity): boolean {
	return (
		left.envelopePublicKey === right.envelopePublicKey &&
		left.transportPublicKeyHash === right.transportPublicKeyHash &&
		left.transportCertificateHash === right.transportCertificateHash
	);
}

/**
 * An active machine UUID stays bound to the keys it paired with, and those keys
 * stay bound to that UUID; re-pairing may only re-confirm the same binding.
 */
export function assertNoActiveKeyConflict(activePeers: readonly ActivePeer[], candidate: PairIdentity): void {
	for (const item of activePeers) {
		if (item.machineUuid === candidate.machineUuid) {
			if (!samePeerKeys(item.identity, candidate))
				throw new Error("Peer machine UUID is already paired with different keys");
		} else if (
			item.identity.envelopePublicKey === candidate.envelopePublicKey ||
			item.identity.transportCertificateHash === candidate.transportCertificateHash ||
			item.identity.transportPublicKeyHash === candidate.transportPublicKeyHash
		) {
			throw new Error("Peer key material is already paired under another machine UUID");
		}
	}
}

/** Owner-only, atomically persisted federation state. */
export class PeerStore {
	readonly #statePath: string;
	readonly #lockPath: string;
	#state: PersistedState;

	constructor(directory: string, state: PersistedState) {
		this.#statePath = path.join(directory, "state.json");
		this.#lockPath = path.join(directory, "state");
		this.#state = state;
	}

	static async open(stateDir: string, now = Date.now()): Promise<PeerStore> {
		const directory = path.join(stateDir, "federation");
		await ensurePrivateDirectory(directory);
		const lockPath = path.join(directory, "state");
		// Read, migrate, and persist under the same inter-process lock `#mutate` uses,
		// so a concurrent process cannot overwrite fresher replay or ACL state.
		return withFileLock(lockPath, async () => {
			const statePath = path.join(directory, "state.json");
			const stored = await readJsonFile<PersistedState>(statePath);
			const state: PersistedState = stored ?? {
				version: 1,
				pending: [],
				active: [],
				replay: {},
				seenPairingIds: {},
				seenMessages: {},
				bootstrapEpoch: 0,
			};
			if (state.version !== 1 || !Array.isArray(state.pending) || !Array.isArray(state.active)) {
				throw new Error("Unsupported or corrupt federation state");
			}
			dropOldShapePending(state);
			state.pending = state.pending.filter(pending => !isExpired(pending, now)).map(resetTransient);
			migrateReplayState(state, now);
			state.bootstrapEpoch = Math.max(Date.now(), (state.bootstrapEpoch ?? 0) + 1);
			const store = new PeerStore(directory, state);
			await store.#persist();
			return store;
		});
	}

	get bootstrapEpoch(): number {
		return this.#state.bootstrapEpoch;
	}

	getPending(pairingId: string): PendingPeer | undefined {
		const pending = this.#state.pending.find(item => item.pairingId === pairingId);
		return pending && !isExpired(pending, Date.now()) ? pending : undefined;
	}

	listPending(): PendingPeer[] {
		const now = Date.now();
		return this.#state.pending.filter(item => !isExpired(item, now));
	}

	/** Whether a pending record for this pairing is still stored but past its expiry. */
	hasExpiredPending(pairingId: string, now = Date.now()): boolean {
		const pending = this.#state.pending.find(item => item.pairingId === pairingId);
		return pending !== undefined && isExpired(pending, now);
	}

	/** Pending records past their expiry that are still stored, for the owner to remove and report. */
	listExpiredPending(now = Date.now()): PendingPeer[] {
		return this.#state.pending.filter(item => isExpired(item, now));
	}

	getActive(machineUuid: string): ActivePeer | undefined {
		return this.#state.active.find(item => item.machineUuid === machineUuid);
	}

	/** Active peer created by this exact pairing, for resuming a transport the initiator never saw finish. */
	getActiveByPairing(pairingId: string, transcriptHash: string): ActivePeer | undefined {
		return this.#state.active.find(
			item => item.pairingId === pairingId && fingerprintsEqual(item.transcriptHash, transcriptHash),
		);
	}

	listActive(): ActivePeer[] {
		return [...this.#state.active];
	}

	/** Compute unique, deterministic machine aliases for all active peers. */
	activeAliasMap(): Map<string, string> {
		const active = this.#state.active;
		const counts = new Map<string, number>();
		const baseByUuid = new Map<string, string>();
		for (const peer of active) {
			const base = machineAliasSlug(peer.identity.displayName, peer.machineUuid);
			baseByUuid.set(peer.machineUuid, base);
			counts.set(base, (counts.get(base) ?? 0) + 1);
		}
		const aliases = new Map<string, string>();
		for (const peer of active) {
			const base = baseByUuid.get(peer.machineUuid)!;
			if ((counts.get(base) ?? 0) === 1) {
				aliases.set(peer.machineUuid, base);
			} else {
				const suffix = peer.machineUuid
					.toLowerCase()
					.replace(/[^a-z0-9]/g, "")
					.slice(0, 6);
				aliases.set(peer.machineUuid, `${base.slice(0, 25)}-${suffix}`);
			}
		}
		return aliases;
	}

	/** Resolve an active peer by exact machineUuid, alias (case-insensitive), or unique UUID prefix (>= 8 chars). */
	resolveActive(selector: string): ActivePeer | undefined {
		const trimmed = selector.trim();
		if (!trimmed) return undefined;
		const byUuid = this.#state.active.find(peer => peer.machineUuid === trimmed);
		if (byUuid) return byUuid;
		const lower = trimmed.toLowerCase();
		const aliases = this.activeAliasMap();
		for (const peer of this.#state.active) {
			if (aliases.get(peer.machineUuid)?.toLowerCase() === lower) return peer;
		}
		if (trimmed.length >= 8) {
			const matches = this.#state.active.filter(peer => peer.machineUuid.startsWith(trimmed));
			if (matches.length === 1) return matches[0];
		}
		return undefined;
	}

	/** Atomically allocate the next local monotonic endpoint sequence number. */
	async nextEndpointSeq(): Promise<number> {
		return this.#mutate(state => {
			const next = (state.endpointSeq ?? 0) + 1;
			state.endpointSeq = next;
			return next;
		});
	}

	/**
	 * Update ONLY the peer's listenEndpoint and endpointSeq after verifying a signed
	 * EndpointUpdate. Pinned keys, machineUuid, transcriptHash, and ACLs never change.
	 */
	async updateActiveEndpoint(machineUuid: string, listenEndpoint: string, endpointSeq: number): Promise<ActivePeer> {
		assertAdvertisableEndpoint(listenEndpoint);
		return this.#mutate(state => {
			const index = state.active.findIndex(item => item.machineUuid === machineUuid);
			if (index < 0) throw new Error("Unknown active peer");
			const current = state.active[index];
			if (!Number.isSafeInteger(endpointSeq) || endpointSeq <= (current.endpointSeq ?? 0)) {
				throw new Error("Stale endpoint update sequence");
			}
			const updated: ActivePeer = {
				...current,
				identity: { ...current.identity, listenEndpoint },
				endpointSeq,
				lastSeenAt: Date.now(),
			};
			state.active[index] = updated;
			return updated;
		});
	}

	hasSeenPairing(pairingId: string): boolean {
		const expiresAt = this.#state.seenPairingIds[pairingId];
		return expiresAt !== undefined && expiresAt > Date.now();
	}

	/**
	 * Record a verified pairing. At most one live pending exists per peer machine;
	 * when this one meets another, {@link preferredPending} picks the survivor, so
	 * two machines that initiated at once converge on the same pairing.
	 */
	async createPending(input: {
		pairingId: string;
		transcript: PairTranscript;
		transcriptHash: string;
		role: "initiator" | "responder";
		now?: number;
		ttlMs?: number;
	}): Promise<CreatedPending> {
		const now = input.now ?? Date.now();
		const ttlMs = input.ttlMs ?? PENDING_TTL_MS;
		return this.#mutate(state => {
			for (const [pairingId, expiresAt] of Object.entries(state.seenPairingIds)) {
				if (expiresAt <= now) delete state.seenPairingIds[pairingId];
			}
			if (state.seenPairingIds[input.pairingId] !== undefined) throw new Error("Pairing ID has already been used");
			if (state.pending.some(item => item.pairingId === input.pairingId)) throw new Error("Pairing already exists");
			if (Object.keys(state.seenPairingIds).length >= MAX_SEEN_PAIRING_IDS) {
				throw new Error("Pairing replay cache is full");
			}
			assertNoActiveKeyConflict(
				state.active,
				input.role === "initiator" ? input.transcript.responder : input.transcript.initiator,
			);
			const pending: PendingPeer = {
				pairingId: input.pairingId,
				transcript: input.transcript,
				transcriptHash: input.transcriptHash,
				role: input.role,
				createdAt: now,
				expiresAt: now + ttlMs,
				transportVerified: false,
				commitReceived: false,
				localConfirmSent: false,
				remoteConfirmReceived: false,
			};
			state.seenPairingIds[input.pairingId] = now + Math.max(ttlMs, PENDING_TTL_MS);
			const peerUuid = pendingPeerIdentity(pending).machineUuid;
			const superseded: CreatedPending["superseded"] = [];
			let survivor = pending;
			// Expired records are not live; they stay until their owner removes and reports them.
			for (const existing of state.pending) {
				if (isExpired(existing, now) || pendingPeerIdentity(existing).machineUuid !== peerUuid) continue;
				const winner = preferredPending(existing, survivor);
				const loser = winner === existing ? survivor : existing;
				superseded.push({ pairingId: loser.pairingId, by: winner.pairingId });
				survivor = winner;
			}
			const losers = new Set(superseded.map(item => item.pairingId));
			state.pending = state.pending.filter(item => !losers.has(item.pairingId));
			if (!losers.has(pending.pairingId)) state.pending.push(pending);
			for (const item of superseded) item.by = survivor.pairingId;
			return { pending, superseded };
		});
	}

	async updatePending(pairingId: string, update: (pending: PendingPeer) => PendingPeer): Promise<PendingPeer> {
		return this.#mutate(state => {
			const index = state.pending.findIndex(item => item.pairingId === pairingId);
			if (index < 0) throw new Error("Unknown or expired pairing");
			const updated = update(state.pending[index]);
			state.pending[index] = updated;
			return updated;
		});
	}

	/** Record the local operator's yes and the access it grants; the peer keeps the remaining time to answer. */
	async acceptPending(pairingId: string, access: PairAccess): Promise<PendingPeer> {
		return this.updatePending(pairingId, pending => ({
			...pending,
			accepted: { message: access.message, revive: access.revive },
		}));
	}

	/** Remove a pending record; false when none was stored (already activated, rejected, or expired). */
	async deletePending(pairingId: string): Promise<boolean> {
		return this.#mutate(state => {
			const before = state.pending.length;
			state.pending = state.pending.filter(item => item.pairingId !== pairingId);
			return state.pending.length < before;
		});
	}

	/**
	 * Activate the peer of a pending pairing. Decided under the lock from the
	 * stored record, never from the caller's copy: a pairing rejected, superseded
	 * or expired while its transport handshake ran must not become active.
	 */
	async activate(input: { pending: PendingPeer; identity: PairIdentity; now?: number }): Promise<ActivePeer> {
		const now = input.now ?? Date.now();
		return this.#mutate(state => {
			assertNoActiveKeyConflict(state.active, input.identity);
			const existing = state.active.find(item => item.machineUuid === input.identity.machineUuid);
			if (existing && fingerprintsEqual(existing.transcriptHash, input.pending.transcriptHash)) {
				state.pending = state.pending.filter(item => item.pairingId !== input.pending.pairingId);
				return existing;
			}
			const stored = state.pending.find(item => item.pairingId === input.pending.pairingId);
			if (
				!stored ||
				isExpired(stored, now) ||
				!fingerprintsEqual(stored.transcriptHash, input.pending.transcriptHash)
			) {
				throw new Error("Unknown or expired pairing");
			}
			const accepted = stored.accepted;
			if (!accepted) throw new Error("Pairing has not been accepted locally");
			// A re-pair takes the grants this operator just chose, so stale ACLs are never carried over silently.
			const active: ActivePeer = {
				machineUuid: input.identity.machineUuid,
				identity: input.identity,
				transcriptHash: input.pending.transcriptHash,
				pairingId: input.pending.pairingId,
				pairedAt: now,
				acl: { presence: true, message: accepted.message, revive: accepted.revive },
			};
			state.active = state.active.filter(item => item.machineUuid !== active.machineUuid);
			state.active.push(active);
			state.pending = state.pending.filter(item => item.pairingId !== input.pending.pairingId);
			return active;
		});
	}

	async setAcl(machineUuid: string, acl: Partial<PeerAcl>): Promise<ActivePeer> {
		return this.#mutate(state => {
			const index = state.active.findIndex(item => item.machineUuid === machineUuid);
			if (index < 0) throw new Error("Unknown active peer");
			const current = state.active[index];
			const updated = { ...current, acl: { ...current.acl, ...acl } };
			state.active[index] = updated;
			return updated;
		});
	}

	/** Remove the active peer created by exactly this pairing and return it; undefined when none is stored. */
	async removeActiveByPairing(pairingId: string, transcriptHash: string): Promise<ActivePeer | undefined> {
		return this.#mutate(state => {
			const peer = state.active.find(
				item => item.pairingId === pairingId && fingerprintsEqual(item.transcriptHash, transcriptHash),
			);
			if (!peer) return undefined;
			state.active = state.active.filter(item => item !== peer);
			delete state.replay[peer.machineUuid];
			return peer;
		});
	}

	async removeActive(machineUuid: string): Promise<void> {
		await this.#mutate(state => {
			state.active = state.active.filter(item => item.machineUuid !== machineUuid);
			delete state.replay[machineUuid];
		});
	}

	async recordPresence(machineUuid: string, bootstrapEpoch: number, presenceSeq: number): Promise<boolean> {
		return this.#mutate(state => {
			const previous = state.replay[machineUuid];
			if (
				previous &&
				(bootstrapEpoch < previous.bootstrapEpoch ||
					(bootstrapEpoch === previous.bootstrapEpoch && presenceSeq <= previous.presenceSeq))
			) {
				return false;
			}
			state.replay[machineUuid] = { bootstrapEpoch, presenceSeq };
			const index = state.active.findIndex(item => item.machineUuid === machineUuid);
			if (index >= 0) state.active[index] = { ...state.active[index], lastSeenAt: Date.now() };
			return true;
		});
	}

	/** Read-only replay check; {@link recordMessage} remains the atomic gate. */
	hasSeenMessage(senderMachineUuid: string, messageId: string, now = Date.now()): boolean {
		const expiresAt = this.#state.seenMessages[`${senderMachineUuid}:${messageId}`];
		return expiresAt !== undefined && expiresAt > now;
	}

	/** Atomically consume a message ID. Expired entries are removed; a sender's full cache fails closed. */
	async recordMessage(
		senderMachineUuid: string,
		messageId: string,
		expiresAt: number,
		now = Date.now(),
	): Promise<boolean> {
		return this.#mutate(state => {
			state.seenMessages ??= {};
			for (const [key, expiry] of Object.entries(state.seenMessages)) {
				if (expiry <= now) delete state.seenMessages[key];
			}
			const key = `${senderMachineUuid}:${messageId}`;
			if (state.seenMessages[key] !== undefined) return false;
			const prefix = `${senderMachineUuid}:`;
			let senderEntries = 0;
			for (const seen in state.seenMessages) {
				if (seen.startsWith(prefix)) senderEntries++;
			}
			if (senderEntries >= MAX_SEEN_MESSAGES_PER_PEER) throw new Error("Message replay cache is full");
			state.seenMessages[key] = expiresAt;
			return true;
		});
	}

	async setLastPresence(machineUuid: string, presence: Presence): Promise<void> {
		await this.#mutate(state => {
			const index = state.active.findIndex(item => item.machineUuid === machineUuid);
			if (index >= 0) {
				state.active[index] = { ...state.active[index], lastPresence: presence, lastSeenAt: Date.now() };
			}
		});
	}

	async #mutate<T>(mutation: (state: PersistedState) => T | Promise<T>): Promise<T> {
		return withFileLock(this.#lockPath, async () => {
			// Reload under the inter-process lock so a second omp process cannot overwrite newer state.
			const stored = await readJsonFile<PersistedState>(this.#statePath);
			if (stored) {
				dropOldShapePending(stored);
				migrateReplayState(stored, Date.now());
				this.#state = stored;
			}
			const result = await mutation(this.#state);
			await this.#persist();
			return result;
		});
	}

	async #persist(): Promise<void> {
		await writeJsonAtomic(this.#statePath, this.#state);
	}
}
