import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import { connect as connectTcp, type Socket } from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { connect as connectTls } from "node:tls";
import { FrameChannel } from "../src/irc/federation/frames";
import { loadOrCreateIdentity, signEnvelope, type IdentityMaterial } from "../src/irc/federation/identity";
import {
	derivedFederationEndpoint,
	DOMAINS,
	parsePairMessage,
	PRESENCE_TTL_MS,
	type Capability,
	type Presence,
} from "../src/irc/federation/protocol";
import {
	FederationService,
	MAX_TLS_HANDSHAKES_PER_IP,
	type FederationServiceOptions,
} from "../src/irc/federation/service";
import { IrcBus } from "../src/irc/bus";
import type { IrcMessage } from "../src/irc/irc-types";
import { AgentRegistry } from "../src/registry/agent-registry";
import { WAKE_BUDGET } from "../src/irc/wake-budget";

const nodes: Array<{ directory: string; service: FederationService }> = [];

async function makeNode(
	name: string,
	agentName = `${name}-agent`,
	messageHandler?: FederationServiceOptions["messageHandler"],
	capabilities?: Capability[],
): Promise<{
	directory: string;
	identity: IdentityMaterial;
	service: FederationService;
}> {
	const directory = await fs.mkdtemp(path.join(os.tmpdir(), `omp-federation-${name}-`));
	const identity = await loadOrCreateIdentity({
		stateDir: directory,
		identityFile: path.join(directory, "identity.json"),
		listenEndpoint: "127.0.0.1:0",
		displayName: name,
		...(capabilities ? { capabilities } : {}),
	});
	const service = await FederationService.create({
		stateDir: directory,
		identity,
		agents: () => [
			{
				instanceId: `${name}-instance`,
				agentId: "coding-agent",
				displayName: agentName,
				status: "idle",
				capabilities: ["presence"],
			},
		],
		...(messageHandler ? { messageHandler } : {}),
	});
	await service.start();
	nodes.push({ directory, service });
	return { directory, identity, service };
}

async function waitFor(predicate: () => boolean, label: string): Promise<void> {
	const deadline = Date.now() + 5_000;
	while (!predicate()) {
		if (Date.now() >= deadline) throw new Error(`Timed out waiting for ${label}`);
		await Bun.sleep(25);
	}
}

async function pairNodes(a: { service: FederationService }, b: { service: FederationService }): Promise<string> {
	b.service.openPairingWindow();
	const pending = await a.service.requestPair(b.service.pairingEndpoint);
	const responderPending = b.service.listPending().find(item => item.pairingId === pending.pairingId);
	expect(responderPending?.fingerprint).toBe(pending.fingerprint);
	await a.service.approve(pending.pairingId, pending.fingerprint);
	await b.service.approve(pending.pairingId, pending.fingerprint);
	await a.service.confirmPair(pending.pairingId);
	await waitFor(
		() => a.service.getRoster().peers[0]?.online === true && b.service.getRoster().peers[0]?.online === true,
		"mutual presence",
	);
	return pending.pairingId;
}

afterEach(async () => {
	await Promise.allSettled(
		nodes.splice(0).map(async node => {
			await node.service.stop();
			await fs.rm(node.directory, { recursive: true, force: true });
		}),
	);
});

describe("federation service", () => {
	it("pairs with explicit approval and exchanges signed presence", async () => {
		const a = await makeNode("a");
		const b = await makeNode("b");
		b.service.openPairingWindow();
		const pending = await a.service.requestPair(b.service.pairingEndpoint);
		const responderPending = b.service.listPending().find(item => item.pairingId === pending.pairingId);
		expect(responderPending?.fingerprint).toBe(pending.fingerprint);
		await a.service.approve(pending.pairingId, pending.fingerprint);
		await expect(a.service.confirmPair(pending.pairingId)).rejects.toThrow("approval_required");
		await b.service.approve(pending.pairingId, pending.fingerprint);
		const active = await a.service.confirmPair(pending.pairingId);
		expect(active.machineUuid).toBe(b.identity.machineUuid);
		await waitFor(
			() => a.service.getRoster().peers[0]?.online === true && b.service.getRoster().peers[0]?.online === true,
			"mutual presence",
		);
		expect(a.service.listRemoteAgents()[0]?.displayName).toBe("b-agent");
		expect(b.service.listRemoteAgents()[0]?.displayName).toBe("a-agent");
		expect(a.service.getRoster().peers[0]?.acl).toEqual({ presence: true, message: false, revive: false });
	});

	it("rejects a wrong approval fingerprint and a closed pairing window", async () => {
		const a = await makeNode("a");
		const b = await makeNode("b");
		await expect(a.service.requestPair(b.service.pairingEndpoint)).rejects.toThrow("pairing_rejected");
		b.service.openPairingWindow();
		const pending = await a.service.requestPair(b.service.pairingEndpoint);
		const wrong = `${pending.fingerprint.slice(0, -1)}${pending.fingerprint.endsWith("A") ? "B" : "A"}`;
		await expect(a.service.approve(pending.pairingId, wrong)).rejects.toThrow("Fingerprint does not match");
		expect(a.service.listPending()[0]?.approved).toBeFalse();
	});

	it("persists active peers and accepts a fresh bootstrap epoch after restart", async () => {
		const a = await makeNode("a");
		const b = await makeNode("b");
		await pairNodes(a, b);
		await a.service.stop();
		const identity = await loadOrCreateIdentity({
			stateDir: a.directory,
			identityFile: path.join(a.directory, "identity.json"),
			listenEndpoint: "127.0.0.1:0",
			displayName: "a",
		});
		const restarted = await FederationService.create({
			stateDir: a.directory,
			identity,
			agents: () => [
				{
					instanceId: "a-restarted",
					agentId: "coding-agent",
					displayName: "a-restarted-agent",
					status: "idle",
					capabilities: ["presence"],
				},
			],
		});
		await restarted.start();
		nodes.push({ directory: a.directory, service: restarted });
		expect(restarted.getRoster().peers).toHaveLength(1);
		await restarted.broadcastPresence();
		await waitFor(
			() => b.service.listRemoteAgents()[0]?.displayName === "a-restarted-agent",
			"presence after restart",
		);
	});

	it("rejects signed presence replay and enforces the presence ACL", async () => {
		const a = await makeNode("a");
		const b = await makeNode("b");
		await pairNodes(a, b);
		const endpoint = derivedFederationEndpoint(b.service.identity.listenEndpoint);
		const socket = connectTls({
			host: endpoint.host,
			port: endpoint.port,
			key: a.identity.transportPrivateKeyPem,
			cert: a.identity.transportCertificate,
			rejectUnauthorized: false,
		});
		const channel = new FrameChannel(socket);
		const connected = Promise.withResolvers<void>();
		socket.once("secureConnect", connected.resolve);
		socket.once("error", connected.reject);
		await connected.promise;
		const sentAt = Date.now();
		const unsigned: Omit<Presence, "signature"> = {
			kind: "presence",
			machineUuid: a.identity.machineUuid,
			bootstrapEpoch: a.service.getRoster().local.bootstrapEpoch,
			presenceSeq: 1,
			sentAt,
			expiresAt: sentAt + PRESENCE_TTL_MS,
			agents: [],
		};
		channel.write({
			...unsigned,
			signature: signEnvelope(a.identity.envelopePrivateKeyPem, DOMAINS.presence, unsigned),
		} satisfies Presence);
		const response = parsePairMessage(await channel.read());
		expect(response.kind).toBe("pair_error");
		if (response.kind === "pair_error") expect(response.message).toContain("replay");
		channel.destroy();
		await b.service.setPeerAcl(a.identity.machineUuid, { presence: false });
		expect(b.service.getRoster().peers[0]?.online).toBeFalse();
	});

	it("delivers real IrcBus messages in both directions with explicit ACL grants", async () => {
		const receivedA: IrcMessage[] = [];
		const receivedB: IrcMessage[] = [];
		const makeBus = (agentId: string, received: IrcMessage[]): IrcBus => {
			const registry = new AgentRegistry();
			registry.register({ id: agentId, displayName: agentId, kind: "sub", session: null, status: "running" });
			const bus = new IrcBus(registry);
			bus.attachReceiver(agentId, message => {
				received.push(message);
			});
			return bus;
		};
		const busA = makeBus("RemoteA", receivedA);
		const busB = makeBus("RemoteB", receivedB);
		const handler =
			(bus: IrcBus): FederationServiceOptions["messageHandler"] =>
			async incoming =>
				bus.send({
					from: `${incoming.senderMachineUuid}/${incoming.from}`,
					to: incoming.to,
					body: incoming.body,
					localOnly: true,
				});
		const a = await makeNode("a", "a-agent", handler(busA));
		const b = await makeNode("b", "b-agent", handler(busB));
		await pairNodes(a, b);
		await expect(a.service.sendMessage(b.identity.machineUuid, "RemoteB", "main", "denied locally")).rejects.toThrow(
			"Message ACL",
		);
		await a.service.setPeerAcl(b.identity.machineUuid, { message: true });
		await expect(a.service.sendMessage(b.identity.machineUuid, "RemoteB", "main", "denied remotely")).rejects.toThrow(
			"Message ACL",
		);
		await b.service.setPeerAcl(a.identity.machineUuid, { message: true });
		const request = await a.service.sendMessage(b.identity.machineUuid, "RemoteB", "main", "hello from A");
		expect(request.outcome).toBe("injected");
		expect(receivedB).toHaveLength(1);
		expect(receivedB[0]).toMatchObject({ to: "RemoteB", body: "hello from A" });
		expect(receivedB[0]?.from).toBe(`${a.identity.machineUuid}/main`);
		const reply = await b.service.sendMessage(a.identity.machineUuid, "RemoteA", "main", "hello back from B");
		expect(reply.outcome).toBe("injected");
		expect(receivedA).toHaveLength(1);
		expect(receivedA[0]).toMatchObject({ to: "RemoteA", body: "hello back from B" });
		expect(receivedA[0]?.from).toBe(`${b.identity.machineUuid}/main`);
	});

	it("enforces the shared wake budget and operator-attended reset", async () => {
		const handler = async () => ({ outcome: "injected" as const });
		const a = await makeNode("a", "a-agent", handler);
		const b = await makeNode("b", "b-agent", handler);
		await pairNodes(a, b);
		await a.service.setPeerAcl(b.identity.machineUuid, { message: true });
		await b.service.setPeerAcl(a.identity.machineUuid, { message: true });
		for (let index = 0; index < WAKE_BUDGET; index++) {
			const receipt = await a.service.sendMessage(b.identity.machineUuid, "RemoteB", "main", `message ${index}`);
			expect(receipt.outcome).toBe("injected");
		}
		await expect(a.service.sendMessage(b.identity.machineUuid, "RemoteB", "main", "over budget")).rejects.toThrow(
			"wake budget",
		);
		await b.service.sendMessage(a.identity.machineUuid, "RemoteA", "main", "operator reply");
		b.service.noteUserInput();
		const afterReset = await a.service.sendMessage(b.identity.machineUuid, "RemoteB", "main", "after reset");
		expect(afterReset.outcome).toBe("injected");
	});

	it("does not reset a peer's wake budget after a failed delivery", async () => {
		const handler: FederationServiceOptions["messageHandler"] = async incoming =>
			incoming.body === "fail"
				? { outcome: "failed" as const, error: "rejected by handler" }
				: { outcome: "injected" as const };
		const a = await makeNode("a", "a-agent", handler);
		const b = await makeNode("b", "b-agent", handler);
		await pairNodes(a, b);
		await a.service.setPeerAcl(b.identity.machineUuid, { message: true });
		await b.service.setPeerAcl(a.identity.machineUuid, { message: true });
		for (let index = 0; index < WAKE_BUDGET; index++) {
			await b.service.sendMessage(a.identity.machineUuid, "RemoteA", "main", `b message ${index}`);
		}
		// A failed delivery must not mark the peer as messaged, so typing here
		// cannot reset the budget this peer already spent.
		const failed = await a.service.sendMessage(b.identity.machineUuid, "RemoteB", "main", "fail");
		expect(failed.outcome).toBe("failed");
		a.service.noteUserInput();
		await expect(b.service.sendMessage(a.identity.machineUuid, "RemoteA", "main", "over budget")).rejects.toThrow(
			"wake budget",
		);
		// A verified successful delivery does mark the peer, so the reset applies.
		const delivered = await a.service.sendMessage(b.identity.machineUuid, "RemoteB", "main", "ok");
		expect(delivered.outcome).toBe("injected");
		a.service.noteUserInput();
		const afterReset = await b.service.sendMessage(a.identity.machineUuid, "RemoteA", "main", "after reset");
		expect(afterReset.outcome).toBe("injected");
	});

	it("rejects presence when the peer does not advertise the presence capability", async () => {
		const a = await makeNode("a");
		const b = await makeNode("b", "b-agent", undefined, ["message"]);
		b.service.openPairingWindow();
		const pending = await a.service.requestPair(b.service.pairingEndpoint);
		await a.service.approve(pending.pairingId, pending.fingerprint);
		await b.service.approve(pending.pairingId, pending.fingerprint);
		await a.service.confirmPair(pending.pairingId);
		await a.service.broadcastPresence();
		await b.service.broadcastPresence();
		await Bun.sleep(300);
		expect(a.service.getRoster().peers[0]?.online).toBeFalse();
		expect(b.service.getRoster().peers[0]?.online).toBeFalse();
		expect(a.service.listRemoteAgents()).toHaveLength(0);
		expect(b.service.listRemoteAgents()).toHaveLength(0);
	});

	it("bounds pre-handshake TLS sockets per IP and releases the count on close", async () => {
		const a = await makeNode("a");
		const endpoint = derivedFederationEndpoint(a.service.pairingEndpoint);
		const held: Socket[] = [];
		for (let index = 0; index < MAX_TLS_HANDSHAKES_PER_IP; index++) {
			held.push(connectTcp({ host: endpoint.host, port: endpoint.port }));
		}
		await waitFor(() => held.every(socket => socket.readyState === "open"), "held raw sockets");
		await Bun.sleep(100);
		const rejected = connectTcp({ host: endpoint.host, port: endpoint.port });
		const closed = Promise.withResolvers<void>();
		rejected.once("close", closed.resolve);
		rejected.once("error", closed.resolve);
		await closed.promise;
		expect(rejected.destroyed).toBeTrue();
		for (const socket of held) socket.destroy();
		await waitFor(() => held.every(socket => socket.destroyed), "held sockets close");
		// The count was released: a real TLS handshake succeeds again.
		const socket = connectTls({
			host: endpoint.host,
			port: endpoint.port,
			key: a.identity.transportPrivateKeyPem,
			cert: a.identity.transportCertificate,
			rejectUnauthorized: false,
		});
		const connected = Promise.withResolvers<void>();
		socket.once("secureConnect", connected.resolve);
		socket.once("error", connected.reject);
		await connected.promise;
		socket.destroy();
	});
});
