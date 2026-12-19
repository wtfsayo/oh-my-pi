import { afterEach, describe, expect, it } from "bun:test";
import { connect as connectTcp, type Socket } from "node:net";
import * as path from "node:path";
import { connect as connectTls } from "node:tls";
import { FrameChannel } from "../src/irc/federation/frames";
import { loadOrCreateIdentity, signEnvelope } from "../src/irc/federation/identity";
import {
	derivedFederationEndpoint,
	DOMAINS,
	PAIR_ERROR,
	parsePairMessage,
	PRESENCE_TTL_MS,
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
import {
	makeNode,
	NO_ACCESS,
	pairNodes,
	stopTrackedNodes,
	trackNode,
	waitFor,
	waitForOutcome,
} from "./helpers/federation-test-helpers";

afterEach(stopTrackedNodes);

describe("federation service", () => {
	it("waits for the responder's answer after the initiator accepts, then pairs and exchanges signed presence", async () => {
		const a = await makeNode("a", { extraServiceOptions: { timeouts: { confirmRetryMs: 50 } } });
		const b = await makeNode("b");
		b.service.openPairingWindow();
		const pending = await a.service.requestPair(b.service.pairingEndpoint);
		const responderPending = b.service.listPending().find(item => item.pairingId === pending.pairingId);
		expect(pending.code).toMatch(/^\d{6}$/);
		expect(responderPending?.code).toBe(pending.code);
		expect(responderPending?.role).toBe("responder");
		await a.service.acceptPair(pending.pairingId, NO_ACCESS);
		// The confirm loop retries over real sockets on the wall clock, so fake timers cannot drive it; this spans
		// several 50ms attempts that each meet `approval_required` while the responder's operator has not answered.
		await Bun.sleep(300);
		expect(a.service.pairingOutcome(pending.pairingId)).toEqual({ state: "pending" });
		expect(a.service.listPending()[0]?.accepted).toBeTrue();
		expect(a.service.getRoster().peers).toEqual([]);
		expect(b.service.getRoster().peers).toEqual([]);
		await b.service.acceptPair(pending.pairingId, NO_ACCESS);
		expect(await waitForOutcome(a.service, pending.pairingId, "active")).toEqual({
			state: "active",
			machineUuid: b.identity.machineUuid,
		});
		await waitForOutcome(b.service, pending.pairingId, "active");
		expect(a.service.listPending()).toEqual([]);
		expect(b.service.listPending()).toEqual([]);
		await waitFor(
			() => a.service.getRoster().peers[0]?.online === true && b.service.getRoster().peers[0]?.online === true,
			"mutual presence",
		);
		expect(a.service.listRemoteAgents()[0]?.displayName).toBe("b-agent");
		expect(b.service.listRemoteAgents()[0]?.displayName).toBe("a-agent");
		expect(a.service.getRoster().peers[0]?.acl).toEqual({ presence: true, message: false, revive: false });
	});

	it("refuses a closed pairing window with the stable pairing_closed code", async () => {
		const a = await makeNode("a");
		const b = await makeNode("b");
		const refused = await a.service.requestPair(b.service.pairingEndpoint).catch((error: unknown) => error);
		expect(refused).toMatchObject({ code: PAIR_ERROR.closed });
		b.service.openPairingWindow();
		b.service.closePairingWindow();
		await expect(a.service.requestPair(b.service.pairingEndpoint)).rejects.toMatchObject({
			code: PAIR_ERROR.closed,
		});
		expect(a.service.listPending()).toEqual([]);
		expect(b.service.listPending()).toEqual([]);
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
		trackNode({ directory: a.directory, service: restarted });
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
		await pairNodes(a, b, { waitForPresence: false });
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
		// The count was released: a real TLS handshake succeeds again. The server sees each client
		// destroy as its own `close` event a moment later, so the first attempt may still meet the bound.
		const deadline = Date.now() + 3_000;
		for (;;) {
			const socket = connectTls({
				host: endpoint.host,
				port: endpoint.port,
				key: a.identity.transportPrivateKeyPem,
				cert: a.identity.transportCertificate,
				rejectUnauthorized: false,
			});
			const connected = Promise.withResolvers<boolean>();
			socket.once("secureConnect", () => connected.resolve(true));
			socket.once("error", () => connected.resolve(false));
			socket.once("close", () => connected.resolve(false));
			const succeeded = await connected.promise;
			socket.destroy();
			if (succeeded) break;
			if (Date.now() >= deadline) throw new Error("The TLS handshake count was never released");
			await Bun.sleep(25);
		}
	});
});
