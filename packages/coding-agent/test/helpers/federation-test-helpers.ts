import { expect } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { connect as connectTls, type TLSSocket } from "node:tls";
import { loadOrCreateIdentity, type IdentityMaterial } from "../../src/irc/federation/identity";
import type { Capability, Endpoint } from "../../src/irc/federation/protocol";
import { FederationService, type FederationServiceOptions } from "../../src/irc/federation/service";

export interface TestFederationNode {
	directory: string;
	identity: IdentityMaterial;
	service: FederationService;
}

export interface MakeNodeOptions {
	agentName?: string;
	messageHandler?: FederationServiceOptions["messageHandler"];
	capabilities?: Capability[];
	listenEndpoint?: string;
	extraServiceOptions?: Partial<FederationServiceOptions>;
	autoStart?: boolean;
}

const trackedNodes: Array<{ directory: string; service: FederationService }> = [];

export function trackNode(node: { directory: string; service: FederationService }): void {
	trackedNodes.push(node);
}

export async function stopTrackedNodes(): Promise<void> {
	await Promise.allSettled(
		trackedNodes.splice(0).map(async node => {
			await node.service.stop();
			await fs.rm(node.directory, { recursive: true, force: true });
		}),
	);
}

export async function makeNode(
	name: string,
	agentNameOrOptions: string | MakeNodeOptions = `${name}-agent`,
	messageHandler?: FederationServiceOptions["messageHandler"],
	capabilities?: Capability[],
): Promise<TestFederationNode> {
	const options: MakeNodeOptions =
		typeof agentNameOrOptions === "string"
			? { agentName: agentNameOrOptions, messageHandler, capabilities }
			: agentNameOrOptions;
	const agentName = options.agentName ?? `${name}-agent`;
	const directory = await fs.mkdtemp(path.join(os.tmpdir(), `omp-federation-${name}-`));
	const identity = await loadOrCreateIdentity({
		stateDir: directory,
		identityFile: path.join(directory, "identity.json"),
		listenEndpoint: options.listenEndpoint ?? "127.0.0.1:0",
		displayName: name,
		...(options.capabilities ? { capabilities: options.capabilities } : {}),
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
		...(options.messageHandler ? { messageHandler: options.messageHandler } : {}),
		...options.extraServiceOptions,
	});
	if (options.autoStart !== false) {
		await service.start();
	}
	const node = { directory, identity, service };
	trackNode(node);
	return node;
}

export async function waitFor(predicate: () => boolean, label: string, timeoutMs = 5_000): Promise<void> {
	const deadline = Date.now() + timeoutMs;
	while (!predicate()) {
		if (Date.now() >= deadline) throw new Error(`Timed out waiting for ${label}`);
		await Bun.sleep(25);
	}
}

export async function pairNodes(
	a: { service: FederationService },
	b: { service: FederationService },
	options: { waitForPresence?: boolean } = {},
): Promise<string> {
	b.service.openPairingWindow();
	const pending = await a.service.requestPair(b.service.pairingEndpoint);
	const responderPending = b.service.listPending().find(item => item.pairingId === pending.pairingId);
	expect(responderPending?.fingerprint).toBe(pending.fingerprint);
	await a.service.approve(pending.pairingId, pending.fingerprint);
	await b.service.approve(pending.pairingId, pending.fingerprint);
	await a.service.confirmPair(pending.pairingId);
	if (options.waitForPresence !== false) {
		await waitFor(
			() => a.service.getRoster().peers[0]?.online === true && b.service.getRoster().peers[0]?.online === true,
			"mutual presence",
		);
	}
	return pending.pairingId;
}

export async function connectRawTls(endpoint: Endpoint, identity?: IdentityMaterial): Promise<TLSSocket> {
	const socket = connectTls({
		host: endpoint.host,
		port: endpoint.port,
		...(identity ? { key: identity.transportPrivateKeyPem, cert: identity.transportCertificate } : {}),
		rejectUnauthorized: false,
		minVersion: "TLSv1.2",
	});
	const connected = Promise.withResolvers<void>();
	socket.once("secureConnect", connected.resolve);
	socket.once("error", connected.reject);
	await connected.promise;
	return socket;
}
