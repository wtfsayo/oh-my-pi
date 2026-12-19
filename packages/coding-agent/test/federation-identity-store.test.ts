import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { withFileLock } from "@oh-my-pi/pi-utils";
import {
	loadOrCreateIdentity,
	publicIdentity,
	signEnvelope,
	verifyEnvelope,
	validateIdentity,
	type IdentityMaterial,
} from "../src/irc/federation/identity";
import { DOMAINS, PENDING_TTL_MS, randomBase64Url, type PairTranscript } from "../src/irc/federation/protocol";
import { MAX_SEEN_PAIRING_IDS, PeerStore } from "../src/irc/federation/store";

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
		expect(identity.capabilities).toEqual(["presence", "message"]);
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
});

describe("federation peer store", () => {
	it("persists approval and active peers but resets transient transport state", async () => {
		const directory = await temporaryDirectory();
		const identity = await makeIdentity(directory, "one");
		const transcript = transcriptFor(identity);
		const store = await PeerStore.open(directory);
		const pending = await store.createPending({
			pairingId: transcript.pairingId,
			transcript,
			transcriptHash: randomBase64Url(32),
			role: "initiator",
		});
		await store.approvePending(pending.pairingId, randomBase64Url(32));
		await store.updatePending(pending.pairingId, current => ({
			...current,
			transportVerified: true,
			commitReceived: true,
		}));
		const reopened = await PeerStore.open(directory);
		const restored = reopened.getPending(pending.pairingId);
		expect(restored?.approved).toBeTrue();
		expect(restored?.transportVerified).toBeFalse();
		expect(restored?.commitReceived).toBeFalse();
		await reopened.activate({ pending: restored!, identity: transcript.responder });
		expect((await PeerStore.open(directory)).getActive(transcript.responder.machineUuid)?.acl).toEqual({
			presence: true,
			message: false,
			revive: false,
		});
		const stateMode = (await fs.stat(path.join(directory, "federation", "state.json"))).mode & 0o777;
		expect(stateMode).toBe(0o600);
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
});
