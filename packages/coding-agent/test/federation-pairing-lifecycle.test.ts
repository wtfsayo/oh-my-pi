import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import { connect as connectTcp } from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { FrameChannel } from "../src/irc/federation/frames";
import {
	loadOrCreateIdentity,
	signEnvelope,
	transportChallenge,
	type IdentityMaterial,
} from "../src/irc/federation/identity";
import {
	derivedFederationEndpoint,
	DOMAINS,
	parseEndpoint,
	parsePairMessage,
	randomBase64Url,
	type PairCommit,
	type PairConfirm,
	type PairMessage,
	type PairTransportChallenge,
	type PairTransportProof,
} from "../src/irc/federation/protocol";
import {
	FederationService,
	type FederationServiceOptions,
	type IncomingAgentMessage,
} from "../src/irc/federation/service";
import { PeerStore } from "../src/irc/federation/store";
import {
	connectRawTls,
	makeNode,
	NO_ACCESS,
	pairNodes,
	stopTrackedNodes,
	trackNode,
	waitFor,
	waitForOutcome,
} from "./helpers/federation-test-helpers";

afterEach(stopTrackedNodes);

async function modeOf(target: string): Promise<number> {
	return (await fs.stat(target)).mode & 0o777;
}

/** A started node built from an explicit identity and store, for cases `makeNode` cannot express. */
async function makeCustomNode(
	name: string,
	options: {
		identity?: (generated: IdentityMaterial) => IdentityMaterial;
		store?: boolean;
		serviceOptions?: Partial<FederationServiceOptions>;
	} = {},
): Promise<{ directory: string; identity: IdentityMaterial; service: FederationService; store?: PeerStore }> {
	const directory = await fs.mkdtemp(path.join(os.tmpdir(), `omp-federation-${name}-`));
	const generated = await loadOrCreateIdentity({
		stateDir: directory,
		identityFile: path.join(directory, "identity.json"),
		listenEndpoint: "127.0.0.1:0",
		displayName: name,
	});
	const identity = options.identity ? options.identity(generated) : generated;
	const store = options.store ? await PeerStore.open(directory) : undefined;
	const service = await FederationService.create({
		stateDir: directory,
		identity,
		agents: () => [
			{
				instanceId: `${name}-instance`,
				agentId: "coding-agent",
				displayName: `${name}-agent`,
				status: "idle",
				capabilities: ["presence"],
			},
		],
		...(store ? { store } : {}),
		...options.serviceOptions,
	});
	trackNode({ directory, service });
	await service.start();
	return { directory, identity, service, store };
}

async function exchange(channel: FrameChannel, message: PairMessage): Promise<PairMessage> {
	channel.write(message);
	return parsePairMessage(await channel.read());
}

describe("federation pairing lifecycle", () => {
	it("refuses a spoofed machine UUID or reused keys while the original pairing stays active", async () => {
		const receivedByB: IncomingAgentMessage[] = [];
		const a = await makeNode("a");
		const b = await makeNode("b", {
			messageHandler: async message => {
				receivedByB.push(message);
				return { outcome: "injected" };
			},
		});
		await pairNodes(a, b);
		const original = b.service.getRoster().peers[0];

		const spoof = await makeCustomNode("spoof", {
			identity: generated => ({ ...generated, machineUuid: a.identity.machineUuid }),
		});
		b.service.openPairingWindow();
		await expect(spoof.service.requestPair(b.service.pairingEndpoint)).rejects.toThrow(
			"pairing_rejected: Peer machine UUID is already paired with different keys",
		);
		const clone = await makeCustomNode("clone", {
			identity: () => ({ ...a.identity, machineUuid: randomBase64Url(16), displayName: "clone" }),
		});
		await expect(clone.service.requestPair(b.service.pairingEndpoint)).rejects.toThrow(
			"pairing_rejected: Peer key material is already paired under another machine UUID",
		);
		expect(b.service.listPending()).toEqual([]);
		const peers = b.service.getRoster().peers;
		expect(peers).toHaveLength(1);
		expect(peers[0]).toMatchObject({
			machineUuid: a.identity.machineUuid,
			endpoint: original.endpoint,
			pairedAt: original.pairedAt,
		});
		// The original binding still authenticates: B accepts A's certificate and signature.
		await a.service.setPeerAcl(b.identity.machineUuid, { message: true });
		await b.service.setPeerAcl(a.identity.machineUuid, { message: true });
		const receipt = await a.service.sendMessage(b.identity.machineUuid, "b-agent", "a-agent", "still paired");
		expect(receipt.outcome).toBe("injected");
		expect(receivedByB.map(message => message.body)).toEqual(["still paired"]);
	});

	it("re-pairs with the same keys from the grants answered again, and pairs again after removal", async () => {
		const a = await makeNode("a");
		const b = await makeNode("b");
		const firstPairing = await pairNodes(a, b);
		await b.service.setPeerAcl(a.identity.machineUuid, { message: true });
		const firstPairedAt = b.service.getRoster().peers[0].pairedAt;

		const secondPairing = await pairNodes(a, b);
		expect(secondPairing).not.toBe(firstPairing);
		const repaired = b.service.getRoster().peers;
		expect(repaired).toHaveLength(1);
		expect(repaired[0].acl).toEqual({ presence: true, message: false, revive: false });
		expect(repaired[0].pairedAt).toBeGreaterThanOrEqual(firstPairedAt);

		await a.service.removePeer(b.identity.machineUuid);
		await b.service.removePeer(a.identity.machineUuid);
		expect(a.service.getRoster().peers).toEqual([]);
		await pairNodes(a, b);
		expect(a.service.getRoster().peers.map(peer => peer.machineUuid)).toEqual([b.identity.machineUuid]);
		expect(b.service.getRoster().peers.map(peer => peer.machineUuid)).toEqual([a.identity.machineUuid]);
	});

	it("activates neither side when the responder's operator says no while the transport handshake runs", async () => {
		const a = await makeCustomNode("a", { store: true });
		const b = await makeNode("b");
		b.service.openPairingWindow();
		const pending = await a.service.requestPair(b.service.pairingEndpoint);
		// Accept on A's store directly so no confirm loop runs while the test drives A's side by hand.
		await a.store!.acceptPending(pending.pairingId, NO_ACCESS);
		await b.service.acceptPair(pending.pairingId, NO_ACCESS);
		const stored = a.store!.getPending(pending.pairingId)!;
		const binding = { pairingId: pending.pairingId, transcriptHash: stored.transcriptHash };

		const pairingChannel = new FrameChannel(connectTcp(parseEndpoint(b.service.pairingEndpoint)));
		const ack = await exchange(pairingChannel, {
			kind: "pair_confirm",
			...binding,
			initiatorSignature: signEnvelope(a.identity.envelopePrivateKeyPem, DOMAINS.initiator, stored.transcript),
		} satisfies PairConfirm);
		pairingChannel.destroy();
		expect(ack.kind).toBe("pair_confirm_ack");

		// B has checked A's proof and waits for A's commit, holding the pending record it read earlier.
		const channel = new FrameChannel(
			await connectRawTls(derivedFederationEndpoint(b.service.identity.listenEndpoint), a.identity),
		);
		const responderChallenge = await exchange(channel, {
			kind: "pair_transport_challenge",
			...binding,
			challenge: transportChallenge(),
		} satisfies PairTransportChallenge);
		if (responderChallenge.kind !== "pair_transport_challenge") throw new Error("Expected responder challenge");
		const unsignedProof: Omit<PairTransportProof, "signature"> = {
			kind: "pair_transport_proof",
			...binding,
			challenge: responderChallenge.challenge,
			machineUuid: a.identity.machineUuid,
			transportPublicKeyHash: a.identity.transportPublicKeyHash,
			transportCertificateHash: a.identity.transportCertificateHash,
			transportKeyEpoch: a.identity.transportKeyEpoch,
		};
		const responderProof = await exchange(channel, {
			...unsignedProof,
			signature: signEnvelope(a.identity.envelopePrivateKeyPem, DOMAINS.transport, unsignedProof),
		});
		expect(responderProof.kind).toBe("pair_transport_proof");

		await b.service.rejectPair(pending.pairingId);
		// B's cancel reached A, which dropped its own record without its operator answering.
		expect(a.service.pairingOutcome(pending.pairingId)).toEqual({ state: "rejected", by: "remote" });

		const unsignedCommit: Omit<PairCommit, "signature"> = {
			kind: "pair_commit",
			...binding,
			signerMachineUuid: a.identity.machineUuid,
			peerMachineUuid: b.identity.machineUuid,
		};
		const afterCommit = await exchange(channel, {
			...unsignedCommit,
			signature: signEnvelope(a.identity.envelopePrivateKeyPem, DOMAINS.commit, unsignedCommit),
		} satisfies PairCommit);
		channel.destroy();
		expect(afterCommit).toEqual({
			kind: "pair_error",
			pairingId: pending.pairingId,
			code: "federation_rejected",
			message: "Unknown or expired pairing",
		});
		expect(b.service.getRoster().peers).toEqual([]);
		expect(a.service.getRoster().peers).toEqual([]);
		expect(a.service.listPending()).toEqual([]);
		expect(b.service.listPending()).toEqual([]);
		expect(b.service.pairingOutcome(pending.pairingId)).toEqual({ state: "rejected", by: "local" });
	});

	it("lets the initiator finish after the responder activated but its commit was lost", async () => {
		const receivedByA: IncomingAgentMessage[] = [];
		const receivedByB: IncomingAgentMessage[] = [];
		const a = await makeCustomNode("a", {
			store: true,
			serviceOptions: {
				messageHandler: async message => {
					receivedByA.push(message);
					return { outcome: "injected" };
				},
			},
		});
		const b = await makeNode("b", {
			messageHandler: async message => {
				receivedByB.push(message);
				return { outcome: "injected" };
			},
		});
		b.service.openPairingWindow();
		const pending = await a.service.requestPair(b.service.pairingEndpoint);
		// Accept on A's store directly so no confirm loop runs while the test drives A's side by hand.
		await a.store!.acceptPending(pending.pairingId, NO_ACCESS);
		await b.service.acceptPair(pending.pairingId, NO_ACCESS);
		const stored = a.store!.getPending(pending.pairingId)!;
		const binding = { pairingId: pending.pairingId, transcriptHash: stored.transcriptHash };

		// Drive A's confirm and transport by hand so B activates while A never reads B's commit.
		const transcript = stored.transcript;
		const pairingSocket = connectTcp(parseEndpoint(b.service.pairingEndpoint));
		const pairingChannel = new FrameChannel(pairingSocket);
		const ack = await exchange(pairingChannel, {
			kind: "pair_confirm",
			...binding,
			initiatorSignature: signEnvelope(a.identity.envelopePrivateKeyPem, DOMAINS.initiator, transcript),
		} satisfies PairConfirm);
		pairingChannel.destroy();
		expect(ack.kind).toBe("pair_confirm_ack");
		await a.store!.updatePending(pending.pairingId, current => ({
			...current,
			localConfirmSent: true,
			remoteConfirmReceived: true,
		}));

		const federationEndpoint = derivedFederationEndpoint(b.service.identity.listenEndpoint);
		const socket = await connectRawTls(federationEndpoint, a.identity);
		const channel = new FrameChannel(socket);
		const responderChallenge = await exchange(channel, {
			kind: "pair_transport_challenge",
			...binding,
			challenge: transportChallenge(),
		} satisfies PairTransportChallenge);
		if (responderChallenge.kind !== "pair_transport_challenge") throw new Error("Expected responder challenge");
		const unsignedProof: Omit<PairTransportProof, "signature"> = {
			kind: "pair_transport_proof",
			...binding,
			challenge: responderChallenge.challenge,
			machineUuid: a.identity.machineUuid,
			transportPublicKeyHash: a.identity.transportPublicKeyHash,
			transportCertificateHash: a.identity.transportCertificateHash,
			transportKeyEpoch: a.identity.transportKeyEpoch,
		};
		const responderProof = await exchange(channel, {
			...unsignedProof,
			signature: signEnvelope(a.identity.envelopePrivateKeyPem, DOMAINS.transport, unsignedProof),
		});
		expect(responderProof.kind).toBe("pair_transport_proof");
		const unsignedCommit: Omit<PairCommit, "signature"> = {
			kind: "pair_commit",
			...binding,
			signerMachineUuid: a.identity.machineUuid,
			peerMachineUuid: b.identity.machineUuid,
		};
		channel.write({
			...unsignedCommit,
			signature: signEnvelope(a.identity.envelopePrivateKeyPem, DOMAINS.commit, unsignedCommit),
		} satisfies PairCommit);
		await waitFor(() => b.service.getRoster().peers.length === 1, "responder activation");
		channel.destroy();
		expect(a.service.getRoster().peers).toEqual([]);
		expect(a.service.listPending().map(item => item.pairingId)).toEqual([pending.pairingId]);

		await b.service.setPeerAcl(a.identity.machineUuid, { message: true });
		const responderBefore = b.service.getRoster().peers[0];

		// Another machine cannot replay the stored binding: B checks the certified transport key.
		const intruder = await makeCustomNode("intruder");
		const intruderSocket = await connectRawTls(federationEndpoint, intruder.identity);
		const intruderReply = await exchange(new FrameChannel(intruderSocket), {
			kind: "pair_transport_challenge",
			...binding,
			challenge: transportChallenge(),
		} satisfies PairTransportChallenge);
		intruderSocket.destroy();
		expect(intruderReply).toMatchObject({
			kind: "pair_error",
			code: "federation_rejected",
			message: "Federation request rejected",
		});

		// After the initiator restarts on its paired port, it resumes the accepted pairing without re-sending pair_confirm.
		const aEndpoint = a.service.pairingEndpoint;
		await a.service.stop();
		const restartedA = await FederationService.create({
			stateDir: a.directory,
			identity: { ...a.identity, listenEndpoint: aEndpoint },
			messageHandler: async message => {
				receivedByA.push(message);
				return { outcome: "injected" };
			},
		});
		await restartedA.start();
		trackNode({ directory: a.directory, service: restartedA });
		a.service = restartedA;

		expect(await waitForOutcome(a.service, pending.pairingId, "active")).toEqual({
			state: "active",
			machineUuid: b.identity.machineUuid,
		});
		expect(a.service.listPending()).toEqual([]);
		const responderAfter = b.service.getRoster().peers;
		expect(responderAfter).toHaveLength(1);
		expect(responderAfter[0].pairedAt).toBe(responderBefore.pairedAt);
		expect(responderAfter[0].acl).toEqual({ presence: true, message: true, revive: false });
		await waitFor(
			() => a.service.getRoster().peers[0]?.online === true && b.service.getRoster().peers[0]?.online === true,
			"mutual presence after recovery",
		);

		await a.service.setPeerAcl(b.identity.machineUuid, { message: true });
		const sent = await a.service.sendMessage(b.identity.machineUuid, "b-agent", "a-agent", "recovered hello");
		expect(sent.outcome).toBe("injected");
		const reply = await b.service.sendMessage(a.identity.machineUuid, "a-agent", "b-agent", "recovered reply");
		expect(reply.outcome).toBe("injected");
		expect(receivedByB.map(message => message.body)).toEqual(["recovered hello"]);
		expect(receivedByA.map(message => message.body)).toEqual(["recovered reply"]);
	});

	it("leaves an existing 0755 identity-file directory untouched", async () => {
		const directory = await fs.mkdtemp(path.join(os.tmpdir(), "omp-federation-shared-"));
		await fs.chmod(directory, 0o755);
		const identity = await loadOrCreateIdentity({
			stateDir: directory,
			identityFile: path.join(directory, "identity.json"),
			listenEndpoint: "127.0.0.1:0",
			displayName: "shared",
		});
		const service = await FederationService.create({ stateDir: directory, identity });
		trackNode({ directory, service });
		await service.start();
		expect(await modeOf(directory)).toBe(0o755);
		expect(await modeOf(path.join(directory, "identity.json"))).toBe(0o600);
		expect(await modeOf(path.join(directory, "federation"))).toBe(0o700);
		expect(await modeOf(path.join(directory, "federation", "state.json"))).toBe(0o600);
	});

	it("refuses to advertise a wildcard bind address", async () => {
		const directory = await fs.mkdtemp(path.join(os.tmpdir(), "omp-federation-wildcard-"));
		try {
			const identity = await loadOrCreateIdentity({
				stateDir: directory,
				identityFile: path.join(directory, "identity.json"),
				listenEndpoint: "127.0.0.1:0",
				displayName: "wildcard",
			});
			for (const listenEndpoint of ["0.0.0.0:0", "[::]:0"]) {
				const wildcard = { ...identity, listenEndpoint };
				await expect(FederationService.create({ stateDir: directory, identity: wildcard })).rejects.toThrow(
					"Wildcard bind address requires a non-wildcard advertiseHost",
				);
			}
			await expect(
				FederationService.create({ stateDir: directory, identity, bindEndpoint: "[::]:0", advertiseHost: "::" }),
			).rejects.toThrow("Wildcard bind address requires a non-wildcard advertiseHost");
		} finally {
			await fs.rm(directory, { recursive: true, force: true });
		}
	});

	it("binds a wildcard address while advertising a dialable host", async () => {
		const viaAdvertise = await makeNode("advertised", {
			listenEndpoint: "0.0.0.0:0",
			extraServiceOptions: { advertiseHost: "127.0.0.1" },
		});
		const viaBind = await makeNode("bound", { extraServiceOptions: { bindEndpoint: "0.0.0.0:0" } });
		for (const node of [viaAdvertise, viaBind]) {
			const pairing = parseEndpoint(node.service.pairingEndpoint);
			expect(pairing.host).toBe("127.0.0.1");
			expect(pairing.port).toBeGreaterThan(0);
			expect(node.service.identity.listenEndpoint).toBe(node.service.pairingEndpoint);
			expect(node.service.federationEndpoint).toBe(`127.0.0.1:${pairing.port + 1}`);
		}

		const peer = await makeNode("peer");
		await pairNodes(peer, viaAdvertise);
		const other = await makeNode("other");
		await pairNodes(viaBind, other);
		expect(peer.service.getRoster().peers[0].endpoint).toBe(viaAdvertise.service.pairingEndpoint);
		expect(other.service.getRoster().peers[0].endpoint).toBe(viaBind.service.pairingEndpoint);
		for (const node of [peer, other]) {
			expect(node.service.getRoster().peers[0].endpoint).not.toContain("0.0.0.0");
		}
	});
});
