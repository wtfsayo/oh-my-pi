import { afterEach, describe, expect, it } from "bun:test";
import { randomBytes } from "node:crypto";
import { createSocket as createUdpSocket, type Socket as UdpSocket } from "node:dgram";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { RelayDiscoveryProvider } from "../src/irc/federation/discovery";
import { loadOrCreateIdentity, signEnvelope } from "../src/irc/federation/identity";
import { DOMAINS } from "../src/irc/federation/protocol";
import { FederationRelayClient, FederationRelayServer } from "../src/irc/federation/relay";
import { FederationService } from "../src/irc/federation/service";
import {
	buildStunBindingRequest,
	buildStunBindingSuccessResponse,
	discoverStunEndpoint,
	parseStunBindingRequest,
	parseStunBindingResponse,
} from "../src/irc/federation/stun";

const tempDirs: string[] = [];
const cleanups: Array<() => Promise<void> | void> = [];

async function makeTempDir(prefix = "omp-fed-wan-"): Promise<string> {
	const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
	tempDirs.push(dir);
	return dir;
}

afterEach(async () => {
	while (cleanups.length > 0) {
		const fn = cleanups.pop()!;
		await fn();
	}
	await Promise.all(tempDirs.splice(0).map(dir => fs.rm(dir, { recursive: true, force: true })));
});

/**
 * Stateful address-restricted NAT simulator on loopback UDP:
 * - Drops EVERY unsolicited inbound packet from a remote `(host, port)` until the local
 *   peer behind this NAT has sent an outbound packet to that remote `(host, port)`.
 * - Rewrites outbound source port to its own external NAT port.
 */
class SimulatedStatefulNat {
	#externalSocket: UdpSocket;
	#externalPort = 0;
	#localSocket: UdpSocket | undefined;
	#localPort = 0;
	#allowedRemotes = new Set<string>();
	droppedInbound = 0;

	constructor() {
		this.#externalSocket = createUdpSocket("udp4");
	}

	get externalEndpoint(): { host: string; port: number } {
		return { host: "127.0.0.1", port: this.#externalPort };
	}

	async start(): Promise<void> {
		await new Promise<void>((resolve, reject) => {
			this.#externalSocket.once("error", reject);
			this.#externalSocket.bind(0, "127.0.0.1", () => {
				this.#externalSocket.off("error", reject);
				this.#externalPort = this.#externalSocket.address().port;
				resolve();
			});
		});
		this.#externalSocket.on("message", (msg, rinfo) => {
			const key = `${rinfo.address}:${rinfo.port}`;
			if (!this.#allowedRemotes.has(key)) {
				this.droppedInbound++;
				return;
			}
			if (this.#localSocket && this.#localPort > 0) {
				// Deliver inbound traffic to the local peer socket with remote NAT info via local forwarder.
				this.#localSocket.emit("message", msg, rinfo);
			}
		});
	}

	/** Wrap a peer's UDP socket so all outbound packets traverse this NAT and open pinholes. */
	attachPeerSocket(peerSocket: UdpSocket): { host: string; port: number } {
		this.#localSocket = peerSocket;
		this.#localPort = peerSocket.address().port;
		const origSend = peerSocket.send.bind(peerSocket) as (
			msg: Buffer,
			port: number,
			host: string,
			cb?: (err: Error | null) => void,
		) => void;
		(peerSocket as unknown as { send: typeof origSend }).send = (msg, port, host, cb) => {
			if (typeof port === "number" && typeof host === "string") {
				this.#allowedRemotes.add(`${host}:${port}`);
				this.#externalSocket.send(msg, port, host, cb);
				return;
			}
			origSend(msg, port, host, cb);
		};
		return this.externalEndpoint;
	}

	stop(): void {
		try {
			this.#externalSocket.close();
		} catch {
			// Ignore.
		}
	}
}

describe("RFC 5389 STUN client and codec", () => {
	it("round-trips IPv4 and IPv6 XOR-MAPPED-ADDRESS and rejects mismatched transaction IDs", () => {
		const { packet, transactionId } = buildStunBindingRequest();
		const parsedTx = parseStunBindingRequest(packet);
		expect(parsedTx?.equals(transactionId)).toBe(true);

		const v4Resp = buildStunBindingSuccessResponse(transactionId, "198.51.100.42", 51234);
		expect(parseStunBindingResponse(v4Resp, transactionId)).toEqual({ host: "198.51.100.42", port: 51234 });

		const v6Resp = buildStunBindingSuccessResponse(transactionId, "2001:db8::1", 44270);
		expect(parseStunBindingResponse(v6Resp, transactionId)).toEqual({ host: "2001:db8:0:0:0:0:0:1", port: 44270 });

		// Wrong transaction ID must be rejected.
		expect(parseStunBindingResponse(v4Resp, randomBytes(12))).toBeUndefined();

		// Corrupted magic cookie must be rejected.
		const badCookie = Buffer.from(v4Resp);
		badCookie[4] ^= 0xff;
		expect(parseStunBindingResponse(badCookie, transactionId)).toBeUndefined();
	});

	it("discovers reflexive UDP endpoint against FederationRelayServer built-in STUN reflector", async () => {
		const relay = new FederationRelayServer({ bindEndpoint: "127.0.0.1:0", enableStunReflector: true });
		await relay.start();
		cleanups.push(() => relay.stop());
		expect(relay.stunEndpoint).toBeDefined();

		const discovered = await discoverStunEndpoint({ servers: [relay.stunEndpoint!], timeoutMs: 1_500 });
		expect(discovered.host).toBe("127.0.0.1");
		expect(discovered.port).toBeGreaterThan(0);
	});
});

describe("WAN NAT hole-punching and zero-knowledge relay transport", () => {
	it("punches through two stateful address-restricted NATs and runs pinned mTLS + streaming read directly over UDP", async () => {
		const relay = new FederationRelayServer({ bindEndpoint: "127.0.0.1:0", enableStunReflector: true });
		await relay.start();
		cleanups.push(() => relay.stop());

		const natA = new SimulatedStatefulNat();
		const natB = new SimulatedStatefulNat();
		await natA.start();
		await natB.start();
		cleanups.push(
			() => natA.stop(),
			() => natB.stop(),
		);

		// Verify unsolicited UDP packet from outside into NAT B is dropped before punching.
		const probeSock = createUdpSocket("udp4");
		await new Promise<void>(resolve => probeSock.bind(0, "127.0.0.1", () => resolve()));
		probeSock.send(Buffer.from("unsolicited"), natB.externalEndpoint.port, natB.externalEndpoint.host);
		await new Promise(r => setTimeout(r, 40));
		probeSock.close();
		expect(natB.droppedInbound).toBe(1);

		const dir = await makeTempDir();
		const dirA = path.join(dir, "a");
		const dirB = path.join(dir, "b");
		// Use RFC 5737 TEST-NET-1 unroutable direct addresses so direct TCP MUST fail and WAN transport is forced!
		const idA = await loadOrCreateIdentity({
			stateDir: dirA,
			displayName: "nat-peer-a",
			listenEndpoint: "192.0.2.10:44370",
			identityFile: path.join(dirA, "id.json"),
		});
		const idB = await loadOrCreateIdentity({
			stateDir: dirB,
			displayName: "nat-peer-b",
			listenEndpoint: "192.0.2.20:44370",
			identityFile: path.join(dirB, "id.json"),
		});

		const clientA = new FederationRelayClient({
			relayEndpoint: relay.endpoint,
			identity: idA,
			udpBindHost: "127.0.0.1",
			resolveUdpEndpoint: async sock => natA.attachPeerSocket(sock),
		});
		const clientB = new FederationRelayClient({
			relayEndpoint: relay.endpoint,
			identity: idB,
			udpBindHost: "127.0.0.1",
			resolveUdpEndpoint: async sock => natB.attachPeerSocket(sock),
		});
		await clientA.start();
		await clientB.start();
		cleanups.push(
			() => clientA.stop(),
			() => clientB.stop(),
		);

		const receivedMessages: string[] = [];
		const largeTranscript = "PUNCH-LINE-🚀\n".repeat(4_500); // >70 KiB over UDP reliable stream!

		const svcA = await FederationService.create({
			stateDir: dirA,
			identity: idA,
			bindEndpoint: "127.0.0.1:0",
			advertiseHost: "192.0.2.10",
			relayClient: clientA,
			timeouts: { connectMs: 4_000 },
		});
		const svcB = await FederationService.create({
			stateDir: dirB,
			identity: idB,
			bindEndpoint: "127.0.0.1:0",
			advertiseHost: "192.0.2.20",
			relayClient: clientB,
			timeouts: { connectMs: 4_000 },
			messageHandler: async msg => {
				receivedMessages.push(msg.body);
				return { outcome: "injected" };
			},
			readHandler: async () => ({ content: largeTranscript, contentType: "text/markdown" }),
		});
		await svcA.start();
		await svcB.start();
		cleanups.push(
			() => svcA.stop(),
			() => svcB.stop(),
		);

		// Relay discovery finds peer B.
		const discovered = await new RelayDiscoveryProvider(clientA).discover();
		expect(discovered.some(peer => peer.machineUuid === svcB.identity.machineUuid && peer.source === "relay")).toBe(
			true,
		);

		// Pair over relay:<machineUuid>, then confirm (transport proof runs over hole-punched mTLS!).
		svcB.openPairingWindow();
		const pending = await svcA.requestPair(`relay:${svcB.identity.machineUuid}`);
		await svcA.approve(pending.pairingId, pending.fingerprint);
		await svcB.approve(pending.pairingId, pending.fingerprint);
		await svcA.confirmPair(pending.pairingId);

		await svcA.setPeerAcl(svcB.identity.machineUuid, { message: true });
		await svcB.setPeerAcl(svcA.identity.machineUuid, { message: true });

		// Send message through simultaneous UDP hole-punching + pinned mTLS.
		const receipt = await svcA.sendMessage(svcB.identity.machineUuid, "main", "operator", "hello-through-nat");
		expect(receipt.outcome).toBe("injected");
		expect(receivedMessages).toEqual(["hello-through-nat"]);
		expect(svcA.lastTransportForPeer(svcB.identity.machineUuid)).toBe("holepunch");

		// Stream >70 KiB remote read over the hole-punched UDP reliable stream + pinned mTLS!
		const read = await svcA.readRemoteAgent(svcB.identity.machineUuid, "WorkerUDP");
		expect(read.content).toBe(largeTranscript);
		expect(svcA.lastTransportForPeer(svcB.identity.machineUuid)).toBe("holepunch");
	}, 15_000);

	it("falls back to zero-knowledge relay when UDP hole-punching is blocked and never exposes plaintext to the relay", async () => {
		const relayedWireChunks: Buffer[] = [];
		const relay = new FederationRelayServer({
			bindEndpoint: "127.0.0.1:0",
			enableStunReflector: false,
			onRelayedBytes: chunk => relayedWireChunks.push(Buffer.from(chunk)),
		});
		await relay.start();
		cleanups.push(() => relay.stop());

		const dir = await makeTempDir();
		const dirA = path.join(dir, "a");
		const dirB = path.join(dir, "b");
		const idA = await loadOrCreateIdentity({
			stateDir: dirA,
			displayName: "relay-peer-a",
			listenEndpoint: "192.0.2.30:44370",
			identityFile: path.join(dirA, "id.json"),
		});
		const idB = await loadOrCreateIdentity({
			stateDir: dirB,
			displayName: "relay-peer-b",
			listenEndpoint: "192.0.2.40:44370",
			identityFile: path.join(dirB, "id.json"),
		});

		const clientA = new FederationRelayClient({
			relayEndpoint: relay.endpoint,
			identity: idA,
			disableHolePunch: true,
		});
		const clientB = new FederationRelayClient({
			relayEndpoint: relay.endpoint,
			identity: idB,
			disableHolePunch: true,
		});
		await clientA.start();
		await clientB.start();
		cleanups.push(
			() => clientA.stop(),
			() => clientB.stop(),
		);

		const secretMessage = "TOP-SECRET-RELAY-CANNOT-READ-9f8e7d6c";
		const secretTranscript = `CONFIDENTIAL-TRANSCRIPT-4a3b2c1d\n${"z".repeat(40_000)}`;
		const svcA = await FederationService.create({
			stateDir: dirA,
			identity: idA,
			bindEndpoint: "127.0.0.1:0",
			advertiseHost: "192.0.2.30",
			relayClient: clientA,
			timeouts: { connectMs: 4_000 },
		});
		const svcB = await FederationService.create({
			stateDir: dirB,
			identity: idB,
			bindEndpoint: "127.0.0.1:0",
			advertiseHost: "192.0.2.40",
			relayClient: clientB,
			timeouts: { connectMs: 4_000 },
			messageHandler: async () => ({ outcome: "woken" }),
			readHandler: async () => ({ content: secretTranscript, contentType: "text/markdown" }),
			reviveHandler: async () => ({ outcome: "revived", status: "idle" }),
		});
		await svcA.start();
		await svcB.start();
		cleanups.push(
			() => svcA.stop(),
			() => svcB.stop(),
		);

		svcB.openPairingWindow();
		const pending = await svcA.requestPair(`relay:${svcB.identity.machineUuid}`);
		await svcA.approve(pending.pairingId, pending.fingerprint);
		await svcB.approve(pending.pairingId, pending.fingerprint);
		await svcA.confirmPair(pending.pairingId);

		await svcA.setPeerAcl(svcB.identity.machineUuid, { message: true, revive: true });
		await svcB.setPeerAcl(svcA.identity.machineUuid, { message: true, revive: true });

		// Reset wire capture right before encrypted federation traffic.
		relayedWireChunks.length = 0;

		const msgReceipt = await svcA.sendMessage(svcB.identity.machineUuid, "main", "operator", secretMessage);
		expect(msgReceipt.outcome).toBe("woken");
		expect(svcA.lastTransportForPeer(svcB.identity.machineUuid)).toBe("relay");

		const readResult = await svcA.readRemoteAgent(svcB.identity.machineUuid, "WorkerSecret");
		expect(readResult.content).toBe(secretTranscript);

		const reviveReceipt = await svcA.reviveRemoteAgent(svcB.identity.machineUuid, "WorkerSecret", "operator");
		expect(reviveReceipt.outcome).toBe("revived");

		// Zero-knowledge guarantee: relay saw encrypted bytes, NEVER plaintext secrets!
		const allRelayedText = Buffer.concat(relayedWireChunks).toString("latin1");
		expect(allRelayedText.length).toBeGreaterThan(40_000);
		expect(allRelayedText).not.toContain(secretMessage);
		expect(allRelayedText).not.toContain("CONFIDENTIAL-TRANSCRIPT-4a3b2c1d");

		// Relay rejects impersonation attempt using peer B's machineUuid with a rogue Ed25519 key.
		const rogueDir = path.join(dir, "rogue");
		const rogueId = await loadOrCreateIdentity({
			stateDir: rogueDir,
			displayName: "rogue",
			listenEndpoint: "127.0.0.1:0",
			identityFile: path.join(rogueDir, "id.json"),
		});
		const spoofedIdentity = { ...rogueId, machineUuid: idB.machineUuid };
		// Verify signature check rejects forged registration using mismatched key.
		const badClient = new FederationRelayClient({
			relayEndpoint: relay.endpoint,
			identity: spoofedIdentity,
		});
		await expect(badClient.start()).rejects.toThrow(/already registered|rejected|closed/i);
		await badClient.stop();

		// Sanity check domain separation on relayRegister vs message.
		const sample = { kind: "register", machineUuid: idA.machineUuid };
		expect(signEnvelope(idA.envelopePrivateKeyPem, DOMAINS.relayRegister, sample)).not.toBe(
			signEnvelope(idA.envelopePrivateKeyPem, DOMAINS.message, sample),
		);
	}, 15_000);
});
