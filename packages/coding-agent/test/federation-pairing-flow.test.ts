import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import { type AddressInfo, connect as connectTcp, createServer, type Server } from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { FrameChannel } from "../src/irc/federation/frames";
import {
	envelopeFingerprint,
	loadOrCreateIdentity,
	publicIdentity,
	signEnvelope,
	type IdentityMaterial,
} from "../src/irc/federation/identity";
import {
	DOMAINS,
	FEDERATION_PROTOCOL,
	PAIR_ERROR,
	pairNonceCommitment,
	parseEndpoint,
	parsePairMessage,
	randomBase64Url,
	type PairIdentity,
	type PairMessage,
	type PairStart,
	type PairTranscript,
} from "../src/irc/federation/protocol";
import { makeNode, NO_ACCESS, pairNodes, stopTrackedNodes, waitForOutcome } from "./helpers/federation-test-helpers";

const servers: Server[] = [];
const directories: string[] = [];

afterEach(async () => {
	await stopTrackedNodes();
	for (const server of servers.splice(0)) server.close();
	await Promise.all(directories.splice(0).map(directory => fs.rm(directory, { recursive: true, force: true })));
});

async function identityFor(name: string): Promise<IdentityMaterial> {
	const directory = await fs.mkdtemp(path.join(os.tmpdir(), `omp-federation-${name}-`));
	directories.push(directory);
	return loadOrCreateIdentity({
		stateDir: directory,
		identityFile: path.join(directory, "identity.json"),
		listenEndpoint: "127.0.0.1:0",
		displayName: name,
	});
}

interface ObservedExchange {
	/** The first frame exactly as it crossed the wire. */
	start: Record<string, unknown>;
	responderNonce: string;
	revealedNonce: string;
}

/**
 * A hostile responder on the plaintext pairing port. It picks its nonce with only
 * the commitment in hand (`responderNonce`), and may sign a transcript over a
 * different nonce once the initiator's is revealed (`signedNonce`).
 */
async function hostileResponder(
	material: IdentityMaterial,
	choose: { responderNonce: () => string; signedNonce?: (revealed: string) => string },
): Promise<{ endpoint: string; exchanges: ObservedExchange[] }> {
	const exchanges: ObservedExchange[] = [];
	const server = createServer(socket => {
		const channel = new FrameChannel(socket);
		void (async () => {
			const raw = (await channel.read()) as Record<string, unknown>;
			const start = parsePairMessage(raw) as PairStart;
			const responderNonce = choose.responderNonce();
			channel.write({ kind: "pair_response", pairingId: start.pairingId, responderNonce, responder });
			const reveal = parsePairMessage(await channel.read());
			if (reveal.kind !== "pair_reveal") throw new Error("Expected pair_reveal");
			exchanges.push({ start: raw, responderNonce, revealedNonce: reveal.initiatorNonce });
			const transcript: PairTranscript = {
				protocol: FEDERATION_PROTOCOL,
				kind: "pair-transcript",
				pairingId: start.pairingId,
				initiatorNonce: reveal.initiatorNonce,
				responderNonce: choose.signedNonce?.(reveal.initiatorNonce) ?? responderNonce,
				initiator: start.initiator,
				responder,
			};
			channel.write({
				kind: "pair_reveal_ack",
				pairingId: start.pairingId,
				transcriptHash: envelopeFingerprint(transcript),
				responderSignature: signEnvelope(material.envelopePrivateKeyPem, DOMAINS.responder, transcript),
			});
			channel.end();
		})().catch(() => channel.destroy());
	});
	servers.push(server);
	const listening = Promise.withResolvers<void>();
	server.listen(0, "127.0.0.1", listening.resolve);
	await listening.promise;
	const endpoint = `127.0.0.1:${(server.address() as AddressInfo).port}`;
	// Connections arrive only after this line, so the handler above always sees it.
	const responder: PairIdentity = { ...publicIdentity(material), listenEndpoint: endpoint };
	return { endpoint, exchanges };
}

/** Open a raw plaintext pairing connection; `send` writes one frame and reads the reply. */
function rawPairingClient(endpoint: string): { send(frame: unknown): Promise<PairMessage>; close(): void } {
	const channel = new FrameChannel(connectTcp(parseEndpoint(endpoint)));
	return {
		async send(frame) {
			channel.write(frame);
			return parsePairMessage(await channel.read());
		},
		close: () => channel.destroy(),
	};
}

describe("federation pairing handshake", () => {
	it("keeps the code out of a responder's reach: the nonce stays hidden until the responder's is fixed", async () => {
		const a = await makeNode("a");
		const fixedNonce = randomBase64Url(16);
		const honest = await hostileResponder(await identityFor("steerer"), { responderNonce: () => fixedNonce });

		const first = await a.service.requestPair(honest.endpoint);
		const second = await a.service.requestPair(honest.endpoint);
		expect(honest.exchanges).toHaveLength(2);
		for (const exchange of honest.exchanges) {
			// Frame 1 carries only a commitment: nothing in it lets the responder compute the transcript.
			expect(Object.keys(exchange.start).sort()).toEqual(["initiator", "initiatorCommitment", "kind", "pairingId"]);
			expect(exchange.start.initiatorCommitment).toBe(
				pairNonceCommitment(
					exchange.start.pairingId as string,
					exchange.revealedNonce,
					exchange.start.initiator as PairIdentity,
				),
			);
		}
		// The same responder nonce, chosen with only the commitment in hand, still lands on unrelated codes.
		expect(first.code).not.toBe(second.code);
		expect(honest.exchanges.map(exchange => exchange.revealedNonce)).not.toContain(fixedNonce);

		// Once the nonce is revealed, a responder that swaps its own nonce to steer the code is caught.
		const swapper = await hostileResponder(await identityFor("swapper"), {
			responderNonce: () => randomBase64Url(16),
			signedNonce: () => randomBase64Url(16),
		});
		await expect(a.service.requestPair(swapper.endpoint)).rejects.toThrow("Responder transcript hash mismatch");
		expect(swapper.exchanges).toHaveLength(1);
		expect(a.service.listPending().map(item => item.peer.listenEndpoint)).toEqual([honest.endpoint]);
	});

	it("refuses a reveal that does not match its commitment and records nothing", async () => {
		const a = await makeNode("a");
		const b = await makeNode("b");
		b.service.openPairingWindow();
		const pairingId = randomBase64Url(16);
		const committed = randomBase64Url(16);
		const client = rawPairingClient(b.service.pairingEndpoint);
		try {
			const response = await client.send({
				kind: "pair_start",
				pairingId,
				initiatorCommitment: pairNonceCommitment(pairingId, committed, a.service.identity),
				initiator: a.service.identity,
			});
			expect(response.kind).toBe("pair_response");
			// A different nonce than the one committed: the initiator trying to steer after seeing the responder's.
			expect(await client.send({ kind: "pair_reveal", pairingId, initiatorNonce: randomBase64Url(16) })).toEqual({
				kind: "pair_error",
				pairingId,
				code: "pairing_rejected",
				message: "Pairing reveal does not match its commitment",
			});
		} finally {
			client.close();
		}
		expect(b.service.listPending()).toEqual([]);
		expect(b.service.pairingOutcome(pairingId)).toEqual({ state: "failed", error: "Unknown pairing" });
	});

	it("answers an old-shape pair_start with pairing_version and records nothing", async () => {
		const a = await makeNode("a");
		const b = await makeNode("b");
		b.service.openPairingWindow();
		const client = rawPairingClient(b.service.pairingEndpoint);
		try {
			expect(
				await client.send({
					kind: "pair_start",
					pairingId: randomBase64Url(16),
					initiatorNonce: randomBase64Url(16),
					initiator: a.service.identity,
				}),
			).toMatchObject({ kind: "pair_error", code: PAIR_ERROR.version });
		} finally {
			client.close();
		}
		expect(b.service.listPending()).toEqual([]);
	});

	it("activates both sides with the access each operator chose", async () => {
		const a = await makeNode("a");
		const b = await makeNode("b");
		const pairingId = await pairNodes(a, b, {
			accessA: { message: true, revive: false },
			accessB: { message: false, revive: true },
		});
		expect(a.service.getRoster().peers.map(peer => [peer.machineUuid, peer.acl])).toEqual([
			[b.identity.machineUuid, { presence: true, message: true, revive: false }],
		]);
		expect(b.service.getRoster().peers.map(peer => [peer.machineUuid, peer.acl])).toEqual([
			[a.identity.machineUuid, { presence: true, message: false, revive: true }],
		]);
		expect(a.service.pairingOutcome(pairingId)).toEqual({ state: "active", machineUuid: b.identity.machineUuid });
		expect(b.service.pairingOutcome(pairingId)).toEqual({ state: "active", machineUuid: a.identity.machineUuid });
	});

	it("ends the pairing on both sides when the responder's operator says no", async () => {
		const a = await makeNode("a", { extraServiceOptions: { timeouts: { confirmRetryMs: 50 } } });
		const b = await makeNode("b");
		b.service.openPairingWindow();
		const pending = await a.service.requestPair(b.service.pairingEndpoint);
		await b.service.rejectPair(pending.pairingId);
		expect(b.service.listPending()).toEqual([]);
		expect(b.service.pairingOutcome(pending.pairingId)).toEqual({ state: "rejected", by: "local" });
		await a.service.acceptPair(pending.pairingId, { message: true, revive: true });
		expect(await waitForOutcome(a.service, pending.pairingId, "rejected")).toEqual({
			state: "rejected",
			by: "remote",
		});
		expect(a.service.listPending()).toEqual([]);
		expect(a.service.getRoster().peers).toEqual([]);
		expect(b.service.getRoster().peers).toEqual([]);
	});

	it("ends the pairing on both sides when the initiator's operator says no", async () => {
		const a = await makeNode("a");
		const b = await makeNode("b");
		b.service.openPairingWindow();
		const pending = await a.service.requestPair(b.service.pairingEndpoint);
		await b.service.acceptPair(pending.pairingId, { message: true, revive: false });
		await a.service.rejectPair(pending.pairingId);
		expect(a.service.pairingOutcome(pending.pairingId)).toEqual({ state: "rejected", by: "local" });
		expect(b.service.pairingOutcome(pending.pairingId)).toEqual({ state: "rejected", by: "remote" });
		expect(a.service.listPending()).toEqual([]);
		expect(b.service.listPending()).toEqual([]);
		await expect(b.service.acceptPair(pending.pairingId, NO_ACCESS)).rejects.toThrow("Unknown or expired pairing");
		expect(a.service.getRoster().peers).toEqual([]);
		expect(b.service.getRoster().peers).toEqual([]);
	});

	it("lets the pairing expire on both sides when the responder's operator never answers", async () => {
		const timeouts = { pendingMs: 400, confirmRetryMs: 50 };
		const a = await makeNode("a", { extraServiceOptions: { timeouts } });
		const b = await makeNode("b", { extraServiceOptions: { timeouts } });
		b.service.openPairingWindow();
		const pending = await a.service.requestPair(b.service.pairingEndpoint);
		expect(pending.expiresAt - pending.createdAt).toBe(400);
		await a.service.acceptPair(pending.pairingId, NO_ACCESS);
		await waitForOutcome(a.service, pending.pairingId, "expired");
		await waitForOutcome(b.service, pending.pairingId, "expired");
		expect(a.service.listPending()).toEqual([]);
		expect(b.service.listPending()).toEqual([]);
		expect(a.service.getRoster().peers).toEqual([]);
		expect(b.service.getRoster().peers).toEqual([]);
	});

	it("converges on one pairing when both machines request at once, and supersedes the other", async () => {
		const a = await makeNode("a");
		const b = await makeNode("b");
		a.service.openPairingWindow();
		b.service.openPairingWindow();
		const [fromA, fromB] = await Promise.all([
			a.service.requestPair(b.service.pairingEndpoint),
			b.service.requestPair(a.service.pairingEndpoint),
		]);
		const aSortsFirst = a.identity.machineUuid < b.identity.machineUuid;
		const winner = aSortsFirst ? fromA : fromB;
		const loser = aSortsFirst ? fromB : fromA;
		for (const node of [a, b]) {
			expect(node.service.listPending().map(item => item.pairingId)).toEqual([winner.pairingId]);
			expect(node.service.pairingOutcome(loser.pairingId)).toEqual({ state: "superseded", by: winner.pairingId });
		}
		expect(a.service.listPending()[0]?.code).toBe(b.service.listPending()[0]?.code);
		await a.service.acceptPair(winner.pairingId, NO_ACCESS);
		await b.service.acceptPair(winner.pairingId, NO_ACCESS);
		await waitForOutcome(a.service, winner.pairingId, "active");
		await waitForOutcome(b.service, winner.pairingId, "active");
		expect(a.service.getRoster().peers.map(peer => peer.machineUuid)).toEqual([b.identity.machineUuid]);
		expect(b.service.getRoster().peers.map(peer => peer.machineUuid)).toEqual([a.identity.machineUuid]);
	});
});
