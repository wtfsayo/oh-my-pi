import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import { type AddressInfo, connect as connectTcp, createServer, type Server } from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { withFileLock } from "@oh-my-pi/pi-utils";
import { AgentsRoomBridge } from "../src/daemon/modules/agents";
import {
	createFederationModule,
	type FederationPairStatus,
	type FederationStatusSnapshot,
} from "../src/daemon/modules/federation";
import type { DiscoveryProvider } from "../src/irc/federation/discovery";
import { PAIR_ERROR } from "../src/irc/federation/protocol";
import {
	daemonCall,
	type DaemonPairNode,
	makeModuleContext,
	makeNode,
	pairDaemons,
	stopTrackedNodes,
	waitForPairStatus,
	waitForSharedCode,
} from "./helpers/federation-test-helpers";

const directories: string[] = [];
const modules: DaemonPairNode[] = [];
const proxies: Server[] = [];

afterEach(async () => {
	for (const proxy of proxies.splice(0)) proxy.close();
	await Promise.all(modules.splice(0).map(node => node.fed.dispose()));
	await stopTrackedNodes();
	await Promise.all(directories.splice(0).map(directory => fs.rm(directory, { recursive: true, force: true })));
});

interface StartedDaemon extends DaemonPairNode {
	endpoint: string;
	machineUuid: string;
}

/**
 * A started federation daemon module on 127.0.0.1 port 0 with mDNS and Tailscale
 * off. `initialDelayMs` decides whether it initiates: 0 at once, 60s never within a test.
 */
async function startDaemon(
	name: string,
	initialDelayMs: number,
	providers: DiscoveryProvider[] = [],
): Promise<StartedDaemon> {
	const stateDir = await fs.mkdtemp(path.join(os.tmpdir(), `omp-federation-daemon-${name}-`));
	directories.push(stateDir);
	const fed = createFederationModule({
		bridge: new AgentsRoomBridge(),
		providersFactory: () => providers,
		pairing: { searchIntervalMs: 50, initialDelayMs: () => initialDelayMs, discoverTimeoutMs: 50 },
	});
	const ctx = makeModuleContext(stateDir);
	await fed.init(ctx);
	const node = { fed, ctx };
	modules.push(node);
	const off = await daemonCall<FederationStatusSnapshot>(node, "status");
	expect(off.state).toBe("off");
	const status = await daemonCall<FederationStatusSnapshot>(node, "start", {
		displayName: name,
		bindEndpoint: "127.0.0.1:0",
		advertiseHost: "127.0.0.1",
		identityFile: path.join(stateDir, "identity.json"),
		mdns: false,
		tailscale: false,
	});
	expect(status.state).toBe("unpaired");
	return { ...node, endpoint: status.local!.pairingEndpoint, machineUuid: status.local!.machineUuid };
}

/** A TCP proxy to `endpoint` that holds every reply for `delayMs`, so a handshake through it stays in flight. */
async function slowProxyTo(endpoint: string, delayMs: number): Promise<string> {
	const [host, port] = endpoint.split(":");
	const proxy = createServer(client => {
		const upstream = connectTcp({ host, port: Number(port) });
		client.pipe(upstream);
		upstream.on("data", chunk => setTimeout(() => client.writable && client.write(chunk), delayMs));
		upstream.on("close", () => setTimeout(() => client.end(), delayMs));
		client.on("error", () => upstream.destroy());
		upstream.on("error", () => client.destroy());
	});
	proxies.push(proxy);
	await new Promise<void>(resolve => proxy.listen(0, "127.0.0.1", resolve));
	return `127.0.0.1:${(proxy.address() as AddressInfo).port}`;
}

async function roster(node: DaemonPairNode): Promise<FederationStatusSnapshot> {
	return daemonCall<FederationStatusSnapshot>(node, "status");
}

async function waitForRoster(
	node: DaemonPairNode,
	predicate: (status: FederationStatusSnapshot) => boolean,
	label: string,
): Promise<FederationStatusSnapshot> {
	const deadline = Date.now() + 5_000;
	for (;;) {
		const status = await roster(node);
		if (predicate(status)) return status;
		if (Date.now() >= deadline) throw new Error(`Timed out waiting for ${label}: ${JSON.stringify(status)}`);
		await Bun.sleep(25);
	}
}

describe("federation daemon pairing session", () => {
	it("pairs two daemons that both run pair, with the access each operator chose", async () => {
		const a = await startDaemon("alpha", 0);
		const b = await startDaemon("beta", 60_000);
		const paired = await pairDaemons(
			a,
			b,
			{ a: a.endpoint, b: b.endpoint },
			{ a: { message: true, revive: false }, b: { message: false, revive: true } },
		);
		expect(paired.a).toMatchObject({
			phase: "paired",
			peer: { machineUuid: b.machineUuid, displayName: "beta", alias: "beta" },
			access: { message: true, revive: false },
		});
		expect(paired.b).toMatchObject({
			phase: "paired",
			peer: { machineUuid: a.machineUuid, displayName: "alpha", alias: "alpha" },
			access: { message: false, revive: true },
		});
		const statusA = await waitForRoster(a, status => status.machines[0]?.online === true, "alpha sees beta online");
		const statusB = await roster(b);
		expect(statusA.state).toBe("paired");
		expect(statusA.machines).toEqual([
			{
				machineUuid: b.machineUuid,
				alias: "beta",
				displayName: "beta",
				online: true,
				messaging: true,
				revive: false,
				sessions: 0,
			},
		]);
		expect(statusB.machines.map(machine => [machine.machineUuid, machine.messaging, machine.revive])).toEqual([
			[a.machineUuid, false, true],
		]);
		expect(statusA.pendingCount).toBe(0);
		expect(statusB.pendingCount).toBe(0);
	});

	it("fails on both sides when either operator answers no", async () => {
		const a = await startDaemon("alpha", 0);
		const b = await startDaemon("beta", 60_000);

		// The initiator says no.
		await daemonCall(a, "pair", { target: b.endpoint });
		await daemonCall(b, "pair", { target: a.endpoint });
		const first = await waitForSharedCode(a, b);
		const declined = await daemonCall<FederationPairStatus>(a, "pair_answer", {
			pairingId: first.a.pairingId,
			accept: false,
		});
		expect(declined).toMatchObject({ phase: "failed", reason: "rejected_here" });
		expect(declined.error).toContain("beta");
		expect(
			await waitForPairStatus(b, status => status.phase === "failed", "beta learns of the refusal"),
		).toMatchObject({ phase: "failed", reason: "rejected_there" });

		// The responder says no; the initiator learns it without its own operator answering.
		await daemonCall(a, "pair", { target: b.endpoint });
		await daemonCall(b, "pair", { target: a.endpoint });
		const second = await waitForSharedCode(a, b);
		expect(second.a.pairingId).not.toBe(first.a.pairingId);
		expect(
			await daemonCall<FederationPairStatus>(b, "pair_answer", { pairingId: second.b.pairingId, accept: false }),
		).toMatchObject({ phase: "failed", reason: "rejected_here" });
		expect(
			await waitForPairStatus(a, status => status.phase === "failed", "alpha learns of the refusal"),
		).toMatchObject({ phase: "failed", reason: "rejected_there" });

		for (const node of [a, b]) {
			const status = await roster(node);
			expect(status.state).toBe("unpaired");
			expect(status.pendingCount).toBe(0);
		}
	});

	it("keeps searching with a hint while the target's window is closed, then pairs once it runs pair", async () => {
		const a = await startDaemon("alpha", 0);
		const b = await startDaemon("beta", 60_000);
		await daemonCall(a, "pair", { target: b.endpoint });
		const waiting = await waitForPairStatus(
			a,
			status => status.hint === `Run \`omp federation pair\` on ${b.endpoint}.`,
			"pairing_closed hint",
		);
		expect(waiting.phase).toBe("searching");
		expect(waiting.found).toEqual({ displayName: b.endpoint });
		expect((await roster(b)).pendingCount).toBe(0);

		// Beta's operator runs pair without naming a machine; alpha's next attempt gets through.
		await daemonCall(b, "pair");
		const shared = await waitForSharedCode(a, b);
		expect(shared.a.found).toBeUndefined();
		await daemonCall(a, "pair_answer", { pairingId: shared.a.pairingId, accept: true });
		await daemonCall(b, "pair_answer", { pairingId: shared.b.pairingId, accept: true });
		const pairedA = await waitForPairStatus(a, status => status.phase === "paired", "alpha paired");
		const pairedB = await waitForPairStatus(b, status => status.phase === "paired", "beta paired");
		expect(pairedA.access).toEqual({ message: false, revive: false });
		expect(pairedB.peer?.machineUuid).toBe(a.machineUuid);
	});

	it("cancels the session, tells the other machine, and closes the pairing window", async () => {
		const a = await startDaemon("alpha", 0);
		const b = await startDaemon("beta", 60_000);
		await daemonCall(a, "pair", { target: b.endpoint });
		await daemonCall(b, "pair", { target: a.endpoint });
		await waitForSharedCode(a, b);
		const cancelled = await daemonCall<FederationPairStatus>(a, "pair_cancel");
		expect(cancelled).toMatchObject({ phase: "failed", reason: "cancelled" });
		expect(await waitForPairStatus(b, status => status.phase === "failed", "beta sees the cancel")).toMatchObject({
			reason: "rejected_there",
		});
		const outsider = await makeNode("outsider");
		await expect(outsider.service.requestPair(a.endpoint)).rejects.toMatchObject({ code: PAIR_ERROR.closed });
		expect((await roster(a)).pendingCount).toBe(0);
		expect((await roster(b)).pendingCount).toBe(0);
	});

	it("leaves no pairing behind when the operator cancels while the outbound handshake is in flight", async () => {
		const a = await startDaemon("alpha", 0);
		const b = await startDaemon("beta", 60_000);
		await daemonCall(b, "pair");
		await daemonCall(a, "pair", { target: await slowProxyTo(b.endpoint, 150) });
		// The handshake needs two delayed replies; cancel between them.
		await Bun.sleep(200);
		expect(await daemonCall<FederationPairStatus>(a, "pair_cancel")).toMatchObject({
			phase: "failed",
			reason: "cancelled",
		});
		// Beta recorded the pairing when the reveal arrived, then alpha's daemon dropped it and said so.
		expect(
			await waitForPairStatus(b, status => status.phase === "failed", "beta is told the pairing was dropped"),
		).toMatchObject({ reason: "rejected_there" });
		await waitForRoster(a, status => status.pendingCount === 0, "alpha holds no pending");
		await waitForRoster(b, status => status.pendingCount === 0, "beta holds no pending");
		// A new session starts clean instead of offering the cancelled pairing again.
		const again = await daemonCall<FederationPairStatus>(a, "pair", { target: b.endpoint });
		expect(again.phase).toBe("searching");
		expect(again.pairingId).toBeUndefined();
	});

	it("answers status while a persisted start waits on the identity, then starts", async () => {
		const stateDir = await fs.mkdtemp(path.join(os.tmpdir(), "omp-federation-daemon-autostart-"));
		directories.push(stateDir);
		await fs.writeFile(
			path.join(stateDir, "config.json"),
			JSON.stringify({
				enabled: true,
				displayName: "gamma",
				bindEndpoint: "127.0.0.1:0",
				advertiseHost: "127.0.0.1",
				identityFile: path.join(stateDir, "identity.json"),
				mdns: false,
				tailscale: false,
			}),
			{ mode: 0o600 },
		);
		const fed = createFederationModule({ bridge: new AgentsRoomBridge(), providersFactory: () => [] });
		const node = { fed, ctx: makeModuleContext(stateDir) };
		modules.push(node);
		// Stand in for an OS vault prompt: the identity read waits on this lock.
		const holding = Promise.withResolvers<void>();
		const release = Promise.withResolvers<void>();
		await fs.mkdir(path.join(stateDir, "federation"), { recursive: true });
		const held = withFileLock(path.join(stateDir, "federation", "identity"), async () => {
			holding.resolve();
			await release.promise;
		});
		await holding.promise;
		try {
			// init must return while the identity is unavailable: the daemon opens its socket only after it does.
			await fed.init(node.ctx);
			expect((await roster(node)).state).toBe("starting");
		} finally {
			release.resolve();
			await held;
		}
		// A call that needs the service waits for the start instead of failing.
		await daemonCall(node, "roster");
		expect((await roster(node)).state).toBe("unpaired");
	});

	it("asks which machine to pair with when discovery finds several", async () => {
		const b = await startDaemon("beta", 60_000);
		const discovered: DiscoveryProvider = {
			name: "mdns",
			async discover() {
				const seenAt = Date.now();
				return [
					{
						source: "mdns",
						displayName: "beta",
						host: "127.0.0.1",
						port: Number(b.endpoint.split(":")[1]),
						pairingEndpoint: b.endpoint,
						federationEndpoint: b.endpoint,
						machineUuid: b.machineUuid,
						seenAt,
					},
					{
						source: "mdns",
						displayName: "gamma",
						host: "127.0.0.1",
						port: 9,
						pairingEndpoint: "127.0.0.1:9",
						federationEndpoint: "127.0.0.1:10",
						seenAt,
					},
				];
			},
		};
		const a = await startDaemon("alpha", 0, [discovered]);
		await daemonCall(b, "pair");
		await daemonCall(a, "pair");
		const choose = await waitForPairStatus(a, status => status.phase === "choose", "machine choice");
		expect(choose.candidates?.map(candidate => candidate.displayName).sort()).toEqual(["beta", "gamma"]);
		await daemonCall(a, "pair_choose", { endpoint: b.endpoint });
		const shared = await waitForSharedCode(a, b);
		expect(shared.a.peer?.machineUuid).toBe(b.machineUuid);
	});
});
