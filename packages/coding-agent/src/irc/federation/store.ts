import * as path from "node:path";
import { withFileLock } from "@oh-my-pi/pi-utils";
import type { PairIdentity, PairTranscript, Presence } from "./protocol";
import { PENDING_TTL_MS } from "./protocol";
import { ensurePrivateDirectory, readJsonFile, writeJsonAtomic } from "./persistence";

export interface PendingPeer {
	pairingId: string;
	transcript: PairTranscript;
	transcriptHash: string;
	role: "initiator" | "responder";
	createdAt: number;
	expiresAt: number;
	approved: boolean;
	approvedFingerprint?: string;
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

export interface ActivePeer {
	machineUuid: string;
	identity: PairIdentity;
	transcriptHash: string;
	pairedAt: number;
	acl: PeerAcl;
	lastPresence?: Presence;
	lastSeenAt?: number;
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
}

/** Fail-closed bound on remembered pairing IDs, mirroring the message replay cache. */
export const MAX_SEEN_PAIRING_IDS = 4096;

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

function resetTransient(pending: PendingPeer): PendingPeer {
	return {
		...pending,
		transportVerified: false,
		commitReceived: false,
		challenge: undefined,
		localConfirmSent: false,
		remoteConfirmReceived: false,
	};
}

function isExpired(pending: PendingPeer, now: number): boolean {
	return pending.expiresAt <= now;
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

	getActive(machineUuid: string): ActivePeer | undefined {
		return this.#state.active.find(item => item.machineUuid === machineUuid);
	}

	listActive(): ActivePeer[] {
		return [...this.#state.active];
	}

	hasSeenPairing(pairingId: string): boolean {
		const expiresAt = this.#state.seenPairingIds[pairingId];
		return expiresAt !== undefined && expiresAt > Date.now();
	}

	async createPending(input: {
		pairingId: string;
		transcript: PairTranscript;
		transcriptHash: string;
		role: "initiator" | "responder";
		now?: number;
	}): Promise<PendingPeer> {
		const now = input.now ?? Date.now();
		return this.#mutate(state => {
			for (const [pairingId, expiresAt] of Object.entries(state.seenPairingIds)) {
				if (expiresAt <= now) delete state.seenPairingIds[pairingId];
			}
			if (state.seenPairingIds[input.pairingId] !== undefined) throw new Error("Pairing ID has already been used");
			if (state.pending.some(item => item.pairingId === input.pairingId)) throw new Error("Pairing already exists");
			if (Object.keys(state.seenPairingIds).length >= MAX_SEEN_PAIRING_IDS) {
				throw new Error("Pairing replay cache is full");
			}
			const pending: PendingPeer = {
				pairingId: input.pairingId,
				transcript: input.transcript,
				transcriptHash: input.transcriptHash,
				role: input.role,
				createdAt: now,
				expiresAt: now + PENDING_TTL_MS,
				approved: false,
				transportVerified: false,
				commitReceived: false,
				localConfirmSent: false,
				remoteConfirmReceived: false,
			};
			state.pending = state.pending.filter(item => !isExpired(item, now));
			state.pending.push(pending);
			state.seenPairingIds[input.pairingId] = now + PENDING_TTL_MS;
			return pending;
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

	async approvePending(pairingId: string, fingerprint: string, now = Date.now()): Promise<PendingPeer> {
		return this.updatePending(pairingId, pending => ({
			...pending,
			approved: true,
			approvedFingerprint: fingerprint,
			expiresAt: Math.max(pending.expiresAt, now + PENDING_TTL_MS),
		}));
	}

	async deletePending(pairingId: string): Promise<void> {
		await this.#mutate(state => {
			state.pending = state.pending.filter(item => item.pairingId !== pairingId);
		});
	}

	async activate(input: { pending: PendingPeer; identity: PairIdentity; now?: number }): Promise<ActivePeer> {
		const now = input.now ?? Date.now();
		return this.#mutate(state => {
			const active: ActivePeer = {
				machineUuid: input.identity.machineUuid,
				identity: input.identity,
				transcriptHash: input.pending.transcriptHash,
				pairedAt: now,
				acl: { presence: true, message: false, revive: false },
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

	/** Atomically consume a message ID. Expired entries are removed; a full cache fails closed. */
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
			if (Object.keys(state.seenMessages).length >= 4096) throw new Error("Message replay cache is full");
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
