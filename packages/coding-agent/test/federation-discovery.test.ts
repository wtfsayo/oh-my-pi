import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { connect as connectTls } from "node:tls";
import {
	decodeMdnsPacket,
	DEFAULT_FEDERATION_PORT,
	detectLocalTailscaleIp,
	DiscoveryManager,
	encodeMdnsQuery,
	encodeMdnsResponse,
	MDNS_SERVICE_TYPE,
	parseTailscalePeers,
	TailscaleDiscoveryProvider,
	type DiscoveredPeer,
	type DiscoveryProvider,
	type TailscaleStatus,
} from "../src/irc/federation/discovery";
import { FrameChannel } from "../src/irc/federation/frames";
import { loadOrCreateIdentity, signEnvelope, type IdentityMaterial } from "../src/irc/federation/identity";
import {
	derivedFederationEndpoint,
	DOMAINS,
	ENDPOINT_UPDATE_TTL_MS,
	machineAliasSlug,
	parsePairMessage,
	type EndpointUpdate,
} from "../src/irc/federation/protocol";
import { FederationService, type IncomingAgentMessage } from "../src/irc/federation/service";

const tempDirs: string[] = [];
const services: FederationService[] = [];

async function makeTempDir(prefix: string): Promise<string> {
	const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
	tempDirs.push(dir);
	return dir;
}

async function createNode(
	displayName: string,
	stateDir: string,
	options: {
		received?: IncomingAgentMessage[];
		identity?: IdentityMaterial;
	} = {},
): Promise<{ service: FederationService; identity: IdentityMaterial }> {
	const identity =
		options.identity ??
		(await loadOrCreateIdentity({
			stateDir,
			identityFile: path.join(stateDir, "identity.json"),
			displayName,
			listenEndpoint: "127.0.0.1:44270",
		}));
	const service = await FederationService.create({
		stateDir,
		identity,
		bindEndpoint: "127.0.0.1:0",
		advertiseHost: "127.0.0.1",
		messageHandler: async incoming => {
			options.received?.push(incoming);
			return { outcome: "injected" };
		},
	});
	await service.start();
	services.push(service);
	return { service, identity };
}

async function pairNodes(initiator: FederationService, responder: FederationService): Promise<void> {
	responder.openPairingWindow();
	const initPending = await initiator.requestPair(responder.pairingEndpoint);
	const respPending = responder.listPending().find(item => item.pairingId === initPending.pairingId);
	if (!respPending) throw new Error("Responder missing pending pairing");
	expect(respPending.fingerprint).toBe(initPending.fingerprint);
	await responder.approve(respPending.pairingId, respPending.fingerprint);
	await initiator.approve(initPending.pairingId, initPending.fingerprint);
	await initiator.confirmPair(initPending.pairingId);
}

afterEach(async () => {
	for (const service of services.splice(0)) {
		await service.stop();
	}
	for (const dir of tempDirs.splice(0)) {
		await fs.rm(dir, { recursive: true, force: true });
	}
});

describe("mDNS wire codec", () => {
	it("round-trips queries and peer advertisements", () => {
		const query = encodeMdnsQuery();
		const decodedQuery = decodeMdnsPacket(query);
		expect(decodedQuery.isResponse).toBe(false);
		expect(decodedQuery.questions).toEqual([{ name: MDNS_SERVICE_TYPE, type: 12 }]);

		const response = encodeMdnsResponse({
			machineUuid: "AAAAAAAAAAAAAAAAAAAAAA",
			displayName: "Studio Mac",
			pairingEndpoint: "192.168.1.42:44270",
		});
		const decoded = decodeMdnsPacket(response, "192.168.1.42");
		expect(decoded.isResponse).toBe(true);
		expect(decoded.peers).toHaveLength(1);
		expect(decoded.peers[0]).toMatchObject({
			source: "mdns",
			displayName: "Studio Mac",
			host: "192.168.1.42",
			port: 44270,
			pairingEndpoint: "192.168.1.42:44270",
			federationEndpoint: "192.168.1.42:44271",
			machineUuid: "AAAAAAAAAAAAAAAAAAAAAA",
		});
	});

	it("ignores TTL=0 goodbye packets", () => {
		const goodbye = encodeMdnsResponse(
			{
				machineUuid: "AAAAAAAAAAAAAAAAAAAAAA",
				displayName: "Studio Mac",
				pairingEndpoint: "192.168.1.42:44270",
			},
			{ ttlSeconds: 0 },
		);
		const decoded = decodeMdnsPacket(goodbye, "192.168.1.42");
		expect(decoded.peers).toHaveLength(0);
	});

	it("rejects DNS compression pointer loops and truncated packets", () => {
		// 12-byte header with QDCOUNT=1 followed by a self-referential pointer at offset 12 (0xc00c).
		const loopPacket = Buffer.alloc(18);
		loopPacket.writeUInt16BE(1, 4); // QDCOUNT = 1
		loopPacket.writeUInt16BE(0xc00c, 12); // pointer to offset 12 -> infinite loop
		expect(() => decodeMdnsPacket(loopPacket)).toThrow(/pointer loop/i);

		expect(() => decodeMdnsPacket(Buffer.alloc(4))).toThrow(/size/i);
	});
});

describe("Tailnet discovery and DiscoveryManager", () => {
	const sampleStatus: TailscaleStatus = {
		Self: {
			HostName: "macbook-pro",
			DNSName: "macbook-pro.tailnet.ts.net.",
			TailscaleIPs: ["100.64.0.1", "fd7a::1"],
			Online: true,
		},
		Peer: {
			a: {
				HostName: "studio-mac",
				DNSName: "studio-mac.tailnet.ts.net.",
				TailscaleIPs: ["100.64.0.2", "fd7a::2"],
				Online: true,
			},
			b: {
				HostName: "offline-box",
				DNSName: "offline-box.tailnet.ts.net.",
				TailscaleIPs: ["100.64.0.3"],
				Online: false,
			},
			c: {
				HostName: "ipv6-only",
				DNSName: "ipv6-only.tailnet.ts.net.",
				TailscaleIPs: ["fd7a::3"],
				Online: true,
			},
		},
	};

	it("filters offline peers, excludes Self, and prefers IPv4", async () => {
		expect(await detectLocalTailscaleIp(async () => sampleStatus)).toBe("100.64.0.1");
		const parsed = parseTailscalePeers(sampleStatus);
		expect(parsed).toEqual([
			{
				displayName: "studio-mac",
				host: "100.64.0.2",
				dnsName: "studio-mac.tailnet.ts.net",
				online: true,
			},
			{
				displayName: "ipv6-only",
				host: "fd7a::3",
				dnsName: "ipv6-only.tailnet.ts.net",
				online: true,
			},
		]);
	});

	it("probes online Tailnet peers and filters closed federation ports", async () => {
		const probed: string[] = [];
		const provider = new TailscaleDiscoveryProvider({
			statusProvider: async () => sampleStatus,
			probe: async (host, port) => {
				probed.push(`${host}:${port}`);
				return host === "100.64.0.2" && port === DEFAULT_FEDERATION_PORT;
			},
		});
		const found = await provider.discover({ timeoutMs: 200 });
		expect(probed).toContain(`100.64.0.2:${DEFAULT_FEDERATION_PORT}`);
		expect(found).toHaveLength(1);
		expect(found[0]).toMatchObject({
			source: "tailscale",
			displayName: "studio-mac",
			pairingEndpoint: `100.64.0.2:${DEFAULT_FEDERATION_PORT}`,
			federationEndpoint: `100.64.0.2:${DEFAULT_FEDERATION_PORT + 1}`,
			tailscaleDnsName: "studio-mac.tailnet.ts.net",
		});
	});

	it("deduplicates mDNS and Tailscale results and annotates paired peers", async () => {
		const mdnsFake: DiscoveryProvider = {
			name: "mdns",
			async discover(): Promise<DiscoveredPeer[]> {
				return [
					{
						source: "mdns",
						displayName: "Studio Mac",
						host: "100.64.0.2",
						port: 44270,
						pairingEndpoint: "100.64.0.2:44270",
						federationEndpoint: "100.64.0.2:44271",
						machineUuid: "studio-uuid-1234567890",
						seenAt: 100,
					},
				];
			},
		};
		const tailscaleFake: DiscoveryProvider = {
			name: "tailscale",
			async discover(): Promise<DiscoveredPeer[]> {
				return [
					{
						source: "tailscale",
						displayName: "studio-mac",
						host: "100.64.0.2",
						port: 44270,
						pairingEndpoint: "100.64.0.2:44270",
						federationEndpoint: "100.64.0.2:44271",
						tailscaleDnsName: "studio-mac.tailnet.ts.net",
						seenAt: 200,
					},
				];
			},
		};
		const manager = new DiscoveryManager([mdnsFake, tailscaleFake], {
			listKnownPeers: () => [{ machineUuid: "studio-uuid-1234567890", endpoint: "100.64.0.2:44270" }],
		});
		const peers = await manager.discover();
		expect(peers).toHaveLength(1);
		expect(peers[0]).toMatchObject({
			paired: true,
			pairedMachineUuid: "studio-uuid-1234567890",
			endpointChanged: false,
			tailscaleDnsName: "studio-mac.tailnet.ts.net",
		});
	});

	it("derives clean deterministic machine alias slugs", () => {
		expect(machineAliasSlug("Studio Mac.local", "abc12345")).toBe("studio-mac");
		expect(machineAliasSlug("MacBook Pro (Work)", "abc12345")).toBe("macbook-pro-work");
		expect(machineAliasSlug("   ", "ABCDEF1234567890")).toBe("abcdef12");
	});
});

describe("Signed Endpoint Mobility", () => {
	it("pushes signed EndpointUpdate on port change without re-pairing and rejects stale/tampered updates", async () => {
		const dirA = await makeTempDir("omp-fed-mob-a-");
		const dirB = await makeTempDir("omp-fed-mob-b-");
		const receivedOnA: IncomingAgentMessage[] = [];
		const nodeA1 = await createNode("Alpha Box", dirA, { received: receivedOnA });
		const nodeB = await createNode("Beta Box", dirB);

		await pairNodes(nodeA1.service, nodeB.service);
		await nodeA1.service.setPeerAcl(nodeB.identity.machineUuid, { message: true });
		await nodeB.service.setPeerAcl(nodeA1.identity.machineUuid, { message: true });

		const originalEndpointA = nodeA1.service.pairingEndpoint;
		await nodeA1.service.stop();

		// Restart A on a brand new ephemeral port with the same persisted identity.
		const nodeA2 = await createNode("Alpha Box", dirA, { received: receivedOnA });
		expect(nodeA2.service.pairingEndpoint).not.toBe(originalEndpointA);

		const announceResults = await nodeA2.service.announceEndpoint();
		expect(announceResults).toEqual([{ machineUuid: nodeB.identity.machineUuid, ok: true }]);

		// B's roster now points to A's new endpoint while keeping pinned keys and ACLs intact.
		const peerAOnB = nodeB.service.getRoster().peers.find(p => p.machineUuid === nodeA2.identity.machineUuid);
		expect(peerAOnB?.endpoint).toBe(nodeA2.service.pairingEndpoint);
		expect(peerAOnB?.acl.message).toBe(true);

		// B messages A directly at the new port without re-pairing.
		const receipt = await nodeB.service.sendMessage(nodeA2.identity.machineUuid, "main", "beta", "post-mobility hi");
		expect(receipt.outcome).toBe("injected");
		expect(receivedOnA.at(-1)?.body).toBe("post-mobility hi");

		// Adversarial check: replay with stale endpointSeq (1) must fail closed.
		const fedB = derivedFederationEndpoint(nodeB.service.pairingEndpoint);
		const sendRawUpdate = async (update: EndpointUpdate) => {
			const socket = connectTls({
				host: fedB.host,
				port: fedB.port,
				key: nodeA2.identity.transportPrivateKeyPem,
				cert: nodeA2.identity.transportCertificate,
				rejectUnauthorized: false,
				minVersion: "TLSv1.2",
				servername: "omp-federation",
			});
			await new Promise<void>((resolve, reject) => {
				socket.once("secureConnect", resolve);
				socket.once("error", reject);
			});
			const channel = new FrameChannel(socket);
			try {
				channel.write(update);
				return parsePairMessage(await channel.read());
			} finally {
				channel.destroy();
			}
		};

		const now = Date.now();
		const staleUnsigned: Omit<EndpointUpdate, "signature"> = {
			kind: "endpoint_update",
			machineUuid: nodeA2.identity.machineUuid,
			listenEndpoint: "127.0.0.1:45555",
			endpointSeq: 1, // Already consumed by announceEndpoint() above.
			sentAt: now,
			expiresAt: now + ENDPOINT_UPDATE_TTL_MS,
		};
		const staleReply = await sendRawUpdate({
			...staleUnsigned,
			signature: signEnvelope(nodeA2.identity.envelopePrivateKeyPem, DOMAINS.endpointUpdate, staleUnsigned),
		});
		expect(staleReply.kind).toBe("pair_error");

		// Adversarial check: tampered signature with higher seq must fail closed.
		const tamperedUnsigned: Omit<EndpointUpdate, "signature"> = {
			...staleUnsigned,
			endpointSeq: 99,
		};
		const badSig = signEnvelope(nodeB.identity.envelopePrivateKeyPem, DOMAINS.endpointUpdate, tamperedUnsigned);
		const tamperedReply = await sendRawUpdate({ ...tamperedUnsigned, signature: badSig });
		expect(tamperedReply.kind).toBe("pair_error");

		// Endpoint on B remains untouched at nodeA2's real endpoint.
		expect(nodeB.service.getRoster().peers[0]?.endpoint).toBe(nodeA2.service.pairingEndpoint);
	});

	it("pulls a signed EndpointUpdate via discovery probe when a paired peer moved while offline", async () => {
		const dirA = await makeTempDir("omp-fed-pull-a-");
		const dirB = await makeTempDir("omp-fed-pull-b-");
		const dirImpostor = await makeTempDir("omp-fed-pull-imp-");
		const receivedOnA: IncomingAgentMessage[] = [];
		const nodeA1 = await createNode("Alpha Pull", dirA, { received: receivedOnA });
		const nodeB = await createNode("Beta Pull", dirB);
		const impostor = await createNode("Impostor", dirImpostor);

		await pairNodes(nodeA1.service, nodeB.service);
		await nodeA1.service.setPeerAcl(nodeB.identity.machineUuid, { message: true });
		await nodeB.service.setPeerAcl(nodeA1.identity.machineUuid, { message: true });

		const oldEndpointA = nodeA1.service.pairingEndpoint;
		await nodeA1.service.stop();

		// Restart A on a new port without calling announceEndpoint().
		const nodeA2 = await createNode("Alpha Pull", dirA, { received: receivedOnA });
		expect(nodeA2.service.pairingEndpoint).not.toBe(oldEndpointA);

		// First: an impostor claiming A's machineUuid via untrusted discovery MUST be rejected by pinned mTLS.
		await expect(
			nodeB.service.probeAndRefreshPeerEndpoint(nodeA2.identity.machineUuid, impostor.service.pairingEndpoint),
		).rejects.toThrow(/certificate/i);
		expect(nodeB.service.getRoster().peers[0]?.endpoint).toBe(oldEndpointA);

		// Now discovery spots the real A at its new port; DiscoveryManager triggers pinned-mTLS refresh.
		const fakeProvider: DiscoveryProvider = {
			name: "mdns",
			async discover(): Promise<DiscoveredPeer[]> {
				const [host, portStr] = nodeA2.service.pairingEndpoint.split(":");
				return [
					{
						source: "mdns",
						displayName: "Alpha Pull",
						host,
						port: Number(portStr),
						pairingEndpoint: nodeA2.service.pairingEndpoint,
						federationEndpoint: nodeA2.service.federationEndpoint,
						machineUuid: nodeA2.identity.machineUuid,
						seenAt: Date.now(),
					},
				];
			},
		};
		const manager = new DiscoveryManager([fakeProvider], {
			listKnownPeers: () =>
				nodeB.service.getRoster().peers.map(p => ({ machineUuid: p.machineUuid, endpoint: p.endpoint })),
			refreshPeerEndpoint: (uuid, endpoint) => nodeB.service.probeAndRefreshPeerEndpoint(uuid, endpoint),
		});
		const discovered = await manager.discover();
		expect(discovered[0]?.paired).toBe(true);
		expect(discovered[0]?.endpointChanged).toBe(false);
		expect(nodeB.service.getRoster().peers[0]?.endpoint).toBe(nodeA2.service.pairingEndpoint);

		const receipt = await nodeB.service.sendMessage(nodeA2.identity.machineUuid, "main", "beta", "pull-refreshed");
		expect(receipt.outcome).toBe("injected");
		expect(receivedOnA.at(-1)?.body).toBe("pull-refreshed");
	});
});
