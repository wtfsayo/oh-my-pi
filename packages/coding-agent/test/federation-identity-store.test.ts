import { afterEach, describe, expect, it, spyOn } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { withFileLock } from "@oh-my-pi/pi-utils";
import {
	defaultVaultNameForStateDir,
	loadOrCreateIdentity,
	publicIdentity,
	signEnvelope,
	updatePublicIdentity,
	verifyEnvelope,
	validateIdentity,
	type IdentityMaterial,
} from "../src/irc/federation/identity";
import {
	DOMAINS,
	PENDING_TTL_MS,
	randomBase64Url,
	type PairIdentity,
	type PairTranscript,
} from "../src/irc/federation/protocol";
import { writeJsonAtomic } from "../src/irc/federation/persistence";
import { MAX_SEEN_PAIRING_IDS, PeerStore, type ActivePeer } from "../src/irc/federation/store";

const NO_ACCESS = { message: false, revive: false };

const temporaryDirectories: string[] = [];

async function temporaryDirectory(): Promise<string> {
	const directory = await fs.mkdtemp(path.join(os.tmpdir(), "omp-federation-test-"));
	temporaryDirectories.push(directory);
	return directory;
}

async function makeIdentity(directory: string, name: string) {
	return loadOrCreateIdentity({
		stateDir: directory,
		identityFile: path.join(directory, "identity.json"),
		listenEndpoint: "127.0.0.1:0",
		displayName: name,
	});
}

function transcriptFor(identity: IdentityMaterial): PairTranscript {
	const initiator = publicIdentity(identity);
	return {
		protocol: "omp-federation/1",
		kind: "pair-transcript",
		pairingId: randomBase64Url(16),
		initiatorNonce: randomBase64Url(16),
		responderNonce: randomBase64Url(16),
		initiator,
		responder: { ...initiator, machineUuid: randomBase64Url(16), displayName: "responder" },
	};
}

function pairTranscript(initiator: PairIdentity, responder: PairIdentity): PairTranscript {
	return {
		protocol: "omp-federation/1",
		kind: "pair-transcript",
		pairingId: randomBase64Url(16),
		initiatorNonce: randomBase64Url(16),
		responderNonce: randomBase64Url(16),
		initiator,
		responder,
	};
}

async function modeOf(target: string): Promise<number> {
	return (await fs.stat(target)).mode & 0o777;
}

afterEach(async () => {
	await Promise.all(
		temporaryDirectories.splice(0).map(directory => fs.rm(directory, { recursive: true, force: true })),
	);
});

describe("federation identity", () => {
	it("creates persistent Ed25519 and transport identities without a vault", async () => {
		const directory = await temporaryDirectory();
		const identity = await makeIdentity(directory, "one");
		validateIdentity(identity);
		expect(identity.envelopePublicKey).toHaveLength(43);
		expect(identity.transportCertificate).toContain("BEGIN CERTIFICATE");
		expect(identity.capabilities).toEqual(["presence", "message", "revive"]);
		const loaded = await makeIdentity(directory, "one");
		expect(loaded.machineUuid).toBe(identity.machineUuid);
		expect(loaded.envelopePublicKey).toBe(identity.envelopePublicKey);
		expect(publicIdentity(identity)).not.toHaveProperty("envelopePrivateKeyPem");
		const mode = (await fs.stat(path.join(directory, "identity.json"))).mode & 0o777;
		expect(mode).toBe(0o600);
	});

	it("signs domain-separated values and rejects tampering", async () => {
		const directory = await temporaryDirectory();
		const identity = await makeIdentity(directory, "one");
		const value = { hello: "world" };
		const signature = signEnvelope(identity.envelopePrivateKeyPem, DOMAINS.responder, value);
		expect(verifyEnvelope(identity.envelopePublicKey, DOMAINS.responder, value, signature)).toBeTrue();
		expect(verifyEnvelope(identity.envelopePublicKey, DOMAINS.initiator, value, signature)).toBeFalse();
		expect(
			verifyEnvelope(identity.envelopePublicKey, DOMAINS.responder, { hello: "tampered" }, signature),
		).toBeFalse();
	});

	it("rejects an identity whose certificate does not match its keys and hashes", async () => {
		const first = await temporaryDirectory();
		const second = await temporaryDirectory();
		const identity = await makeIdentity(first, "one");
		const other = await makeIdentity(second, "two");
		// A different but valid certificate must not validate against the original keys.
		expect(() => validateIdentity({ ...identity, transportCertificate: other.transportCertificate })).toThrow(
			"Transport certificate does not match the certified public key",
		);
		// The recorded certificate hash must match the actual certificate bytes.
		expect(() => validateIdentity({ ...identity, transportCertificateHash: other.transportCertificateHash })).toThrow(
			"Transport certificate hash mismatch",
		);
		// Swapping every public transport field still cannot match the private key.
		expect(() =>
			validateIdentity({
				...identity,
				transportPublicKey: other.transportPublicKey,
				transportPublicKeyHash: other.transportPublicKeyHash,
				transportCertificate: other.transportCertificate,
				transportCertificateHash: other.transportCertificateHash,
			}),
		).toThrow("Transport private/public key mismatch");
	});

	it("rejects display names that are empty, oversized, or carry control or bidi characters", async () => {
		const directory = await temporaryDirectory();
		const identity = await makeIdentity(directory, "one");
		validateIdentity({ ...identity, displayName: "Studio Mac ✓" });
		for (const displayName of [
			"",
			"   ",
			"x".repeat(129),
			"evil\u202eexe",
			"line\nbreak",
			"zero\u200fwidth",
			"c1\u0085",
		]) {
			expect(() => validateIdentity({ ...identity, displayName })).toThrow("Federation display name");
		}
	});

	it("keeps an existing identity-file directory's mode and makes only new directories owner-only", async () => {
		const root = await temporaryDirectory();
		await fs.chmod(root, 0o755);
		const shared = path.join(root, "shared");
		await fs.mkdir(shared, { mode: 0o755 });
		await fs.chmod(shared, 0o755);
		const stateDir = path.join(root, "state");
		const identityFile = path.join(shared, "identity.json");
		await loadOrCreateIdentity({ stateDir, identityFile, listenEndpoint: "127.0.0.1:0", displayName: "one" });
		expect(await modeOf(shared)).toBe(0o755);
		expect(await modeOf(identityFile)).toBe(0o600);
		expect(await modeOf(stateDir)).toBe(0o700);
		expect(await modeOf(path.join(stateDir, "federation"))).toBe(0o700);

		const nestedFile = path.join(root, "nested", "deeper", "identity.json");
		await loadOrCreateIdentity({
			stateDir,
			identityFile: nestedFile,
			listenEndpoint: "127.0.0.1:0",
			displayName: "two",
		});
		expect(await modeOf(path.join(root, "nested"))).toBe(0o700);
		expect(await modeOf(path.join(root, "nested", "deeper"))).toBe(0o700);
		expect(await modeOf(nestedFile)).toBe(0o600);
		expect(await modeOf(root)).toBe(0o755);
	});

	it("names the --identity-file flag when the macOS Keychain is locked, and keeps other vault errors", async () => {
		const directory = await temporaryDirectory();
		const options = {
			stateDir: directory,
			listenEndpoint: "127.0.0.1:0",
			displayName: "locked",
			vaultService: "omp-federation-test-never-real",
			vaultName: "locked-vault",
		};
		const vaultFailure = (code: string): Error =>
			Object.assign(new Error("User interaction is not allowed. (code: -25308)"), { code });
		const get = spyOn(Bun.secrets, "get");
		try {
			for (const code of ["ERR_SECRETS_INTERACTION_NOT_ALLOWED", "ERR_SECRETS_INTERACTION_REQUIRED"]) {
				get.mockImplementation(async () => {
					throw vaultFailure(code);
				});
				const error = await loadOrCreateIdentity(options).catch((caught: unknown) => caught);
				expect(error).toBeInstanceOf(Error);
				expect((error as Error).message).toContain("Keychain is locked");
				expect((error as Error).message).toContain("--identity-file <path>");
			}
			get.mockImplementation(async () => {
				throw vaultFailure("ERR_SECRETS_PLATFORM_ERROR");
			});
			const other = await loadOrCreateIdentity(options).catch((caught: unknown) => caught);
			expect((other as Error).message).toStartWith("OS credential vault is unavailable");
			expect((other as Error).message).not.toContain("--identity-file");
		} finally {
			get.mockRestore();
		}
		// No identity was written to a file as a fallback.
		expect(await fs.readdir(path.join(directory, "federation"))).not.toContain("identity.json");
	});

	it("refuses to replace an identity file that is a symlink", async () => {
		const root = await temporaryDirectory();
		const identity = await makeIdentity(root, "one");
		const target = path.join(root, "target.json");
		await fs.writeFile(target, "{}", { mode: 0o600 });
		const linked = path.join(root, "linked-identity.json");
		await fs.symlink(target, linked);
		await expect(
			updatePublicIdentity(
				{ stateDir: root, identityFile: linked, listenEndpoint: "127.0.0.1:4100", displayName: "one" },
				identity,
			),
		).rejects.toThrow("Refusing symlinked state file");
		expect(await fs.readFile(target, "utf8")).toBe("{}");
		expect((await fs.lstat(linked)).isSymbolicLink()).toBeTrue();
	});
});

describe("federation peer store", () => {
	it("persists the local answer and active peers but resets transient transport state", async () => {
		const directory = await temporaryDirectory();
		const identity = await makeIdentity(directory, "one");
		const transcript = transcriptFor(identity);
		const store = await PeerStore.open(directory);
		const { pending } = await store.createPending({
			pairingId: transcript.pairingId,
			transcript,
			transcriptHash: randomBase64Url(32),
			role: "initiator",
		});
		await store.acceptPending(pending.pairingId, { message: true, revive: false });
		await store.updatePending(pending.pairingId, current => ({
			...current,
			transportVerified: true,
			commitReceived: true,
		}));
		const reopened = await PeerStore.open(directory);
		const restored = reopened.getPending(pending.pairingId);
		expect(restored?.accepted).toEqual({ message: true, revive: false });
		expect(restored?.transportVerified).toBeFalse();
		expect(restored?.commitReceived).toBeFalse();
		await reopened.activate({ pending: restored!, identity: transcript.responder });
		expect((await PeerStore.open(directory)).getActive(transcript.responder.machineUuid)?.acl).toEqual({
			presence: true,
			message: true,
			revive: false,
		});
		const stateMode = (await fs.stat(path.join(directory, "federation", "state.json"))).mode & 0o777;
		expect(stateMode).toBe(0o600);
	});

	it("binds active machine UUIDs to their keys and records the activating pairing", async () => {
		const directory = await temporaryDirectory();
		const local = publicIdentity(await makeIdentity(directory, "local"));
		const peer = publicIdentity(await makeIdentity(await temporaryDirectory(), "peer"));
		const other = publicIdentity(await makeIdentity(await temporaryDirectory(), "other"));
		const store = await PeerStore.open(directory);
		const first = pairTranscript(local, peer);
		const { pending: firstCreated } = await store.createPending({
			pairingId: first.pairingId,
			transcript: first,
			transcriptHash: randomBase64Url(32),
			role: "initiator",
		});
		const firstPending = await store.acceptPending(firstCreated.pairingId, NO_ACCESS);
		const active = await store.activate({ pending: firstPending, identity: peer });
		expect(active.pairingId).toBe(first.pairingId);
		const reopened = await PeerStore.open(directory);
		expect(reopened.getActiveByPairing(first.pairingId, firstPending.transcriptHash)?.machineUuid).toBe(
			peer.machineUuid,
		);
		expect(reopened.getActiveByPairing(first.pairingId, randomBase64Url(32))).toBeUndefined();
		expect(reopened.getActiveByPairing(randomBase64Url(16), firstPending.transcriptHash)).toBeUndefined();

		const spoofed: PairIdentity = { ...other, machineUuid: peer.machineUuid };
		const reused: PairIdentity = { ...peer, machineUuid: other.machineUuid };
		const reusedEnvelope: PairIdentity = { ...other, envelopePublicKey: peer.envelopePublicKey };
		const createFor = async (remote: PairIdentity, role: "initiator" | "responder") => {
			const transcript = role === "initiator" ? pairTranscript(local, remote) : pairTranscript(remote, local);
			const { pending } = await reopened.createPending({
				pairingId: transcript.pairingId,
				transcript,
				transcriptHash: randomBase64Url(32),
				role,
			});
			return reopened.acceptPending(pending.pairingId, NO_ACCESS);
		};
		await expect(createFor(spoofed, "initiator")).rejects.toThrow(
			"Peer machine UUID is already paired with different keys",
		);
		await expect(createFor(spoofed, "responder")).rejects.toThrow(
			"Peer machine UUID is already paired with different keys",
		);
		await expect(createFor(reused, "responder")).rejects.toThrow(
			"Peer key material is already paired under another machine UUID",
		);
		await expect(createFor(reusedEnvelope, "initiator")).rejects.toThrow(
			"Peer key material is already paired under another machine UUID",
		);

		// Activation re-checks the binding: a legitimate pending record cannot activate swapped keys.
		const otherPending = await createFor(other, "initiator");
		await expect(reopened.activate({ pending: otherPending, identity: spoofed })).rejects.toThrow(
			"Peer machine UUID is already paired with different keys",
		);
		await expect(reopened.activate({ pending: otherPending, identity: reused })).rejects.toThrow(
			"Peer key material is already paired under another machine UUID",
		);
		expect(reopened.getActive(peer.machineUuid)?.identity).toEqual(peer);

		// Re-pairing with the same keys is allowed and takes only the grants answered for it.
		await reopened.setAcl(peer.machineUuid, { message: true });
		const repairPending = await createFor({ ...peer, listenEndpoint: "127.0.0.1:4100" }, "initiator");
		const repaired = await reopened.activate({
			pending: repairPending,
			identity: { ...peer, listenEndpoint: "127.0.0.1:4100" },
		});
		expect(repaired.pairingId).toBe(repairPending.pairingId);
		expect(repaired.identity.listenEndpoint).toBe("127.0.0.1:4100");
		expect(repaired.acl).toEqual({ presence: true, message: false, revive: false });
		expect(reopened.listActive()).toHaveLength(1);
		expect(reopened.getActiveByPairing(first.pairingId, firstPending.transcriptHash)).toBeUndefined();
	});

	it("refuses to activate a pending the local operator has not accepted", async () => {
		const directory = await temporaryDirectory();
		const identity = await makeIdentity(directory, "one");
		const transcript = transcriptFor(identity);
		const store = await PeerStore.open(directory);
		const { pending } = await store.createPending({
			pairingId: transcript.pairingId,
			transcript,
			transcriptHash: randomBase64Url(32),
			role: "initiator",
		});
		await expect(store.activate({ pending, identity: transcript.responder })).rejects.toThrow(
			"Pairing has not been accepted locally",
		);
		// The caller's copy does not count: an accepted copy of a stored, unaccepted pending is still refused.
		await expect(
			store.activate({ pending: { ...pending, accepted: NO_ACCESS }, identity: transcript.responder }),
		).rejects.toThrow("Pairing has not been accepted locally");
		expect(store.listActive()).toEqual([]);
		expect(store.getPending(pending.pairingId)?.pairingId).toBe(pending.pairingId);
	});

	it("refuses to activate from a stale pending once the stored record is gone or differs", async () => {
		const directory = await temporaryDirectory();
		const identity = await makeIdentity(directory, "one");
		const transcript = transcriptFor(identity);
		const store = await PeerStore.open(directory);
		const { pending: created } = await store.createPending({
			pairingId: transcript.pairingId,
			transcript,
			transcriptHash: randomBase64Url(32),
			role: "initiator",
		});
		const stale = await store.acceptPending(created.pairingId, { message: true, revive: true });
		await expect(
			store.activate({ pending: { ...stale, transcriptHash: randomBase64Url(32) }, identity: transcript.responder }),
		).rejects.toThrow("Unknown or expired pairing");
		// The operator rejects while the transport handshake still holds the record it read earlier.
		expect(await store.deletePending(stale.pairingId)).toBeTrue();
		expect(await store.deletePending(stale.pairingId)).toBeFalse();
		await expect(store.activate({ pending: stale, identity: transcript.responder })).rejects.toThrow(
			"Unknown or expired pairing",
		);
		expect(store.listActive()).toEqual([]);
		expect((await PeerStore.open(directory)).listActive()).toEqual([]);
	});

	it("builds the access from the stored answer, not the caller's copy", async () => {
		const directory = await temporaryDirectory();
		const identity = await makeIdentity(directory, "one");
		const transcript = transcriptFor(identity);
		const store = await PeerStore.open(directory);
		const { pending: created } = await store.createPending({
			pairingId: transcript.pairingId,
			transcript,
			transcriptHash: randomBase64Url(32),
			role: "initiator",
		});
		const accepted = await store.acceptPending(created.pairingId, NO_ACCESS);
		const active = await store.activate({
			pending: { ...accepted, accepted: { message: true, revive: true } },
			identity: transcript.responder,
		});
		expect(active.acl).toEqual({ presence: true, message: false, revive: false });
	});

	it("keeps one pending per peer: the initiator sorting first wins, and the newer wins from one initiator", async () => {
		const directory = await temporaryDirectory();
		const local = publicIdentity(await makeIdentity(directory, "local"));
		const peer = publicIdentity(await makeIdentity(await temporaryDirectory(), "peer"));
		const store = await PeerStore.open(directory);
		const create = async (initiator: PairIdentity, responder: PairIdentity) => {
			const transcript = pairTranscript(initiator, responder);
			return store.createPending({
				pairingId: transcript.pairingId,
				transcript,
				transcriptHash: randomBase64Url(32),
				role: initiator === local ? "initiator" : "responder",
			});
		};
		const [first, second] = [local, peer].sort((left, right) => (left.machineUuid < right.machineUuid ? -1 : 1));
		const firstInitiated = await create(first, first === local ? peer : local);
		const secondInitiated = await create(second, second === local ? peer : local);
		// The pairing initiated by the machine whose UUID sorts first survives, whichever arrived first.
		expect(secondInitiated.superseded).toEqual([
			{ pairingId: secondInitiated.pending.pairingId, by: firstInitiated.pending.pairingId },
		]);
		expect(store.listPending().map(item => item.pairingId)).toEqual([firstInitiated.pending.pairingId]);
		const again = await create(first, first === local ? peer : local);
		expect(again.superseded).toEqual([{ pairingId: firstInitiated.pending.pairingId, by: again.pending.pairingId }]);
		expect(store.listPending().map(item => item.pairingId)).toEqual([again.pending.pairingId]);
	});

	it("loads a state file written by the previous build: active peers intact, old-shape pending dropped", async () => {
		const directory = await temporaryDirectory();
		const local = publicIdentity(await makeIdentity(directory, "local"));
		const peer = publicIdentity(await makeIdentity(await temporaryDirectory(), "peer"));
		const now = Date.now();
		const active: ActivePeer = {
			machineUuid: peer.machineUuid,
			identity: peer,
			transcriptHash: randomBase64Url(32),
			pairingId: randomBase64Url(16),
			pairedAt: now - 60_000,
			acl: { presence: true, message: true, revive: false },
			lastSeenAt: now - 1_000,
			endpointSeq: 3,
		};
		const oldPending = pairTranscript(local, { ...peer, machineUuid: randomBase64Url(16), displayName: "other" });
		await writeJsonAtomic(path.join(directory, "federation", "state.json"), {
			version: 1,
			pending: [
				{
					pairingId: oldPending.pairingId,
					transcript: oldPending,
					transcriptHash: randomBase64Url(32),
					role: "initiator",
					createdAt: now,
					expiresAt: now + PENDING_TTL_MS,
					approved: false,
					transportVerified: false,
					commitReceived: false,
					localConfirmSent: false,
					remoteConfirmReceived: false,
				},
			],
			active: [active],
			replay: { [peer.machineUuid]: { bootstrapEpoch: now - 5_000, presenceSeq: 7 } },
			seenPairingIds: { [oldPending.pairingId]: now + PENDING_TTL_MS },
			seenMessages: {},
			bootstrapEpoch: now - 5_000,
			endpointSeq: 2,
		});
		const store = await PeerStore.open(directory);
		expect(store.listActive()).toEqual([active]);
		expect(store.resolveActive("peer")?.machineUuid).toBe(peer.machineUuid);
		expect(store.listPending()).toEqual([]);
		expect(store.getPending(oldPending.pairingId)).toBeUndefined();
		// The active peer keeps its replay floor and its pairing binding.
		expect(await store.recordPresence(peer.machineUuid, now - 5_000, 7)).toBeFalse();
		expect(store.getActiveByPairing(active.pairingId!, active.transcriptHash)?.machineUuid).toBe(peer.machineUuid);
		const persisted = JSON.parse(await fs.readFile(path.join(directory, "federation", "state.json"), "utf8")) as {
			pending: unknown[];
		};
		expect(persisted.pending).toEqual([]);
	});

	it("rejects presence replay across reopen", async () => {
		const directory = await temporaryDirectory();
		const store = await PeerStore.open(directory);
		expect(await store.recordPresence("machine", 4, 8)).toBeTrue();
		expect(await store.recordPresence("machine", 4, 8)).toBeFalse();
		expect(await store.recordPresence("machine", 3, 99)).toBeFalse();
		expect(await (await PeerStore.open(directory)).recordPresence("machine", 4, 7)).toBeFalse();
		expect(await (await PeerStore.open(directory)).recordPresence("machine", 5, 1)).toBeTrue();
	});

	it("waits for the inter-process state lock before opening", async () => {
		const directory = await temporaryDirectory();
		await fs.mkdir(path.join(directory, "federation"), { recursive: true });
		const lockPath = path.join(directory, "federation", "state");
		const gate = Promise.withResolvers<void>();
		let acquired = false;
		const holding = withFileLock(lockPath, async () => {
			acquired = true;
			await gate.promise;
		});
		const deadline = Date.now() + 5_000;
		while (!acquired) {
			if (Date.now() >= deadline) throw new Error("Timed out waiting for lock acquisition");
			await Bun.sleep(10);
		}
		let opened = false;
		const opening = PeerStore.open(directory).then(store => {
			opened = true;
			return store;
		});
		await Bun.sleep(250);
		expect(opened).toBeFalse();
		gate.resolve();
		await holding;
		const store = await opening;
		expect(opened).toBeTrue();
		expect(store.listActive()).toEqual([]);
	});

	it("expires seen pairing IDs, migrates the legacy list, and fails closed when full", async () => {
		const directory = await temporaryDirectory();
		const identity = await makeIdentity(directory, "one");
		const store = await PeerStore.open(directory);
		const stale = transcriptFor(identity);
		await store.createPending({
			pairingId: stale.pairingId,
			transcript: stale,
			transcriptHash: randomBase64Url(32),
			role: "initiator",
			now: Date.now() - PENDING_TTL_MS - 1000,
		});
		// The entry already expired, so the ID is no longer treated as used.
		expect(store.hasSeenPairing(stale.pairingId)).toBeFalse();
		const fresh = transcriptFor(identity);
		await store.createPending({
			pairingId: fresh.pairingId,
			transcript: fresh,
			transcriptHash: randomBase64Url(32),
			role: "initiator",
		});
		expect(store.hasSeenPairing(fresh.pairingId)).toBeTrue();
		const statePath = path.join(directory, "federation", "state.json");
		// The legacy unbounded array form is migrated to expiring entries on open.
		const legacy = JSON.parse(await fs.readFile(statePath, "utf8")) as Record<string, unknown>;
		legacy.seenPairingIds = [fresh.pairingId];
		await fs.writeFile(statePath, JSON.stringify(legacy));
		const reopened = await PeerStore.open(directory);
		expect(reopened.hasSeenPairing(fresh.pairingId)).toBeTrue();
		const migrated = JSON.parse(await fs.readFile(statePath, "utf8")) as {
			seenPairingIds: Record<string, number>;
		};
		expect(Array.isArray(migrated.seenPairingIds)).toBeFalse();
		expect(migrated.seenPairingIds[fresh.pairingId]).toBeGreaterThan(Date.now());
		// A full replay cache fails closed instead of forgetting used IDs.
		const full = JSON.parse(await fs.readFile(statePath, "utf8")) as Record<string, unknown>;
		const seen: Record<string, number> = {};
		for (let index = 0; index < MAX_SEEN_PAIRING_IDS; index++) {
			seen[randomBase64Url(16)] = Date.now() + PENDING_TTL_MS;
		}
		full.seenPairingIds = seen;
		await fs.writeFile(statePath, JSON.stringify(full));
		const fullStore = await PeerStore.open(directory);
		await expect(
			fullStore.createPending({
				pairingId: randomBase64Url(16),
				transcript: transcriptFor(identity),
				transcriptHash: randomBase64Url(32),
				role: "initiator",
			}),
		).rejects.toThrow("Pairing replay cache is full");
	});

	it("scopes default OS vault names per state directory so parallel installs do not collide", async () => {
		const dirA = await temporaryDirectory();
		const dirB = await temporaryDirectory();
		const nameA1 = await defaultVaultNameForStateDir(dirA);
		const nameA2 = await defaultVaultNameForStateDir(dirA);
		const nameB = await defaultVaultNameForStateDir(dirB);
		expect(nameA1).toBe(nameA2);
		expect(nameA1).not.toBe(nameB);
		expect(nameA1).toStartWith("federation-identity-v1:");
	});
});
