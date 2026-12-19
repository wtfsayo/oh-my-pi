import { expect } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { connect as connectTls, type TLSSocket } from "node:tls";
import { loadOrCreateIdentity, type IdentityMaterial } from "../../src/irc/federation/identity";
import type { ModuleClient, ModuleContext } from "../../src/daemon/module";
import type { FederationDaemonModule, FederationPairStatus } from "../../src/daemon/modules/federation";
import type { Capability, Endpoint } from "../../src/irc/federation/protocol";
import {
	FederationService,
	type FederationServiceOptions,
	type PairingOutcome,
} from "../../src/irc/federation/service";
import type { PairAccess } from "../../src/irc/federation/store";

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

export const NO_ACCESS: PairAccess = { message: false, revive: false };

/** Wait until a pairing reaches `state`; any other finished outcome fails at once with its details. */
export async function waitForOutcome(
	service: FederationService,
	pairingId: string,
	state: PairingOutcome["state"],
	timeoutMs = 5_000,
): Promise<PairingOutcome> {
	const deadline = Date.now() + timeoutMs;
	for (;;) {
		const outcome = service.pairingOutcome(pairingId);
		if (outcome.state === state) return outcome;
		if (outcome.state !== "pending") {
			throw new Error(`Pairing ended as ${JSON.stringify(outcome)} while waiting for ${state}`);
		}
		if (Date.now() >= deadline) throw new Error(`Timed out waiting for pairing outcome ${state}`);
		await Bun.sleep(25);
	}
}

/**
 * Pair `a` (initiator) with `b` (responder) the way two operators do: both see
 * the same code and both accept, each granting its own access.
 */
export async function pairNodes(
	a: { service: FederationService },
	b: { service: FederationService },
	options: {
		waitForPresence?: boolean;
		accessA?: PairAccess;
		accessB?: PairAccess;
		/** What `a` dials; defaults to `b`'s pairing endpoint. */
		target?: string;
		timeoutMs?: number;
	} = {},
): Promise<string> {
	b.service.openPairingWindow();
	const pending = await a.service.requestPair(options.target ?? b.service.pairingEndpoint);
	const responderPending = b.service.listPending().find(item => item.pairingId === pending.pairingId);
	expect(responderPending?.code).toBe(pending.code);
	await b.service.acceptPair(pending.pairingId, options.accessB ?? NO_ACCESS);
	await a.service.acceptPair(pending.pairingId, options.accessA ?? NO_ACCESS);
	await waitForOutcome(a.service, pending.pairingId, "active", options.timeoutMs);
	await waitForOutcome(b.service, pending.pairingId, "active", options.timeoutMs);
	if (options.waitForPresence !== false) {
		await waitFor(
			() => a.service.getRoster().peers[0]?.online === true && b.service.getRoster().peers[0]?.online === true,
			"mutual presence",
		);
	}
	return pending.pairingId;
}

export const testDaemonClient: ModuleClient = { connectionId: "test-conn", pid: process.pid, build: "test" };

export function makeModuleContext(stateDir: string): ModuleContext {
	return {
		stateDir,
		spawn() {
			throw new Error("spawn unused in test");
		},
		adoptChild() {
			return undefined;
		},
		changed() {},
		unit() {
			return undefined;
		},
	};
}

export interface DaemonPairNode {
	fed: FederationDaemonModule;
	ctx: ModuleContext;
}

export async function daemonCall<T>(node: DaemonPairNode, method: string, params: object = {}): Promise<T> {
	return (await node.fed.call(node.ctx, method, params, testDaemonClient, undefined)) as T;
}

/** Long-poll `pair_status` until `predicate` holds. */
export async function waitForPairStatus(
	node: DaemonPairNode,
	predicate: (status: FederationPairStatus) => boolean,
	label: string,
	timeoutMs = 10_000,
): Promise<FederationPairStatus> {
	const deadline = Date.now() + timeoutMs;
	let status = await daemonCall<FederationPairStatus>(node, "pair_status");
	while (!predicate(status)) {
		const remaining = deadline - Date.now();
		if (remaining <= 0) throw new Error(`Timed out waiting for ${label}; last status ${JSON.stringify(status)}`);
		status = await daemonCall<FederationPairStatus>(node, "pair_status", {
			afterRevision: status.revision,
			waitMs: Math.min(remaining, 1_000),
		});
	}
	return status;
}

/** Wait until both daemons show the code of the same pairing, and check that the codes match. */
export async function waitForSharedCode(
	a: DaemonPairNode,
	b: DaemonPairNode,
	timeoutMs = 10_000,
): Promise<{ a: FederationPairStatus; b: FederationPairStatus }> {
	const deadline = Date.now() + timeoutMs;
	for (;;) {
		const statusA = await daemonCall<FederationPairStatus>(a, "pair_status");
		const statusB = await daemonCall<FederationPairStatus>(b, "pair_status");
		if (statusA.phase === "code" && statusB.phase === "code" && statusA.pairingId === statusB.pairingId) {
			expect(statusA.code).toMatch(/^\d{6}$/);
			expect(statusB.code).toBe(statusA.code);
			return { a: statusA, b: statusB };
		}
		if (Date.now() >= deadline) {
			throw new Error(`Timed out waiting for a shared code: ${JSON.stringify({ a: statusA, b: statusB })}`);
		}
		await Bun.sleep(25);
	}
}

/** Run `pair` on both daemons (each targeting the other), check the shared code, and answer yes on both. */
export async function pairDaemons(
	a: DaemonPairNode,
	b: DaemonPairNode,
	endpoints: { a: string; b: string },
	access: { a?: PairAccess; b?: PairAccess } = {},
): Promise<{ a: FederationPairStatus; b: FederationPairStatus }> {
	await daemonCall(a, "pair", { target: endpoints.b });
	await daemonCall(b, "pair", { target: endpoints.a });
	const { a: codeA, b: codeB } = await waitForSharedCode(a, b);
	await daemonCall(a, "pair_answer", { pairingId: codeA.pairingId, accept: true, access: access.a ?? NO_ACCESS });
	await daemonCall(b, "pair_answer", { pairingId: codeB.pairingId, accept: true, access: access.b ?? NO_ACCESS });
	return {
		a: await waitForPairStatus(a, status => status.phase === "paired", "paired on a"),
		b: await waitForPairStatus(b, status => status.phase === "paired", "paired on b"),
	};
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
