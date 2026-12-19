import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import type { ModuleClient, ModuleContext, ModuleTunnel } from "../../src/daemon/module";
import { AgentsRoomBridge, RoomUnit } from "../../src/daemon/modules/agents";
import { createFederationModule, type FederationDaemonModule } from "../../src/daemon/modules/federation";
import { Settings } from "../../src/config/settings";
import { AgentProtocolHandler } from "../../src/internal-urls/agent-protocol";
import { parseInternalUrl } from "../../src/internal-urls/parse";
import type { PendingApproval } from "../../src/irc/federation/service";
import {
	formatPeerAddress,
	lineReader,
	parsePeerAddress,
	type MeshDown,
	type MeshUp,
} from "../../src/irc/mesh-protocol";

const tempDirs: string[] = [];
const cleanups: Array<() => Promise<void>> = [];

async function makeTempDir(prefix: string): Promise<string> {
	const dir = await fs.mkdtemp(path.join(os.tmpdir(), prefix));
	tempDirs.push(dir);
	return dir;
}

function makeContext(stateDir: string): ModuleContext {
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

const dummyClient: ModuleClient = {
	connectionId: "test-conn",
	pid: process.pid,
	build: "test",
};

interface FakeInstance {
	pid: number;
	received: MeshDown[];
	sendUp(message: MeshUp): void;
	close(): void;
	waitFor<T extends MeshDown["t"]>(
		type: T,
		predicate?: (msg: Extract<MeshDown, { t: T }>) => boolean,
		timeoutMs?: number,
	): Promise<Extract<MeshDown, { t: T }>>;
}

function attachFakeInstance(room: RoomUnit, pid: number): FakeInstance {
	let onData: ((chunk: Uint8Array) => void) | undefined;
	let onClose: ((reason: string | null) => void) | undefined;
	const received: MeshDown[] = [];
	const waiters: Array<(msg: MeshDown) => boolean> = [];
	const encoder = new TextEncoder();

	const tunnel: ModuleTunnel = {
		client: { connectionId: `conn-${pid}`, pid, build: "test" },
		send(data: string | Uint8Array): boolean {
			const bytes = typeof data === "string" ? encoder.encode(data) : data;
			lineReader(raw => {
				const msg = raw as MeshDown;
				received.push(msg);
				for (let i = waiters.length - 1; i >= 0; i--) {
					if (waiters[i](msg)) waiters.splice(i, 1);
				}
			})(bytes);
			return true;
		},
		drained: () => Promise.resolve(),
		start(dataCb, closeCb) {
			onData = dataCb;
			onClose = closeCb;
		},
		close() {
			onClose?.("closed");
		},
	};
	room.attach(tunnel);

	return {
		pid,
		received,
		sendUp(message: MeshUp) {
			onData?.(encoder.encode(`${JSON.stringify(message)}\n`));
		},
		close() {
			onClose?.("closed");
		},
		waitFor(type, predicate, timeoutMs = 5_000) {
			const existing = received.find(
				msg => msg.t === type && (!predicate || predicate(msg as Extract<MeshDown, { t: typeof type }>)),
			);
			if (existing) return Promise.resolve(existing as Extract<MeshDown, { t: typeof type }>);
			return new Promise((resolve, reject) => {
				const timer = setTimeout(() => reject(new Error(`Timed out waiting for ${type}`)), timeoutMs);
				waiters.push(msg => {
					if (msg.t !== type) return false;
					const typed = msg as Extract<MeshDown, { t: typeof type }>;
					if (predicate && !predicate(typed)) return false;
					clearTimeout(timer);
					resolve(typed);
					return true;
				});
			});
		},
	};
}

async function createDaemonNode(name: string): Promise<{
	bridge: AgentsRoomBridge;
	room: RoomUnit;
	fed: FederationDaemonModule;
	ctx: ModuleContext;
}> {
	const stateDir = await makeTempDir(`omp-daemon-fed-${name}-`);
	const bridge = new AgentsRoomBridge();
	const room = new RoomUnit(bridge);
	const fed = createFederationModule({ bridge, providersFactory: () => [] });
	const ctx = makeContext(stateDir);
	await fed.init(ctx);
	cleanups.push(async () => {
		await fed.dispose();
		await room.stop("test cleanup");
	});
	return { bridge, room, fed, ctx };
}

afterEach(async () => {
	for (const fn of cleanups.splice(0).reverse()) {
		await fn();
	}
	for (const dir of tempDirs.splice(0)) {
		await fs.rm(dir, { recursive: true, force: true });
	}
});

describe("Cross-machine PeerAddress parsing", () => {
	it("parses and formats local and remote machine addresses without colliding with local ids", () => {
		expect(parsePeerAddress("12345")).toEqual({ pid: 12345 });
		expect(parsePeerAddress("12345/Scout")).toEqual({ pid: 12345, id: "Scout" });
		expect(parsePeerAddress("52214@studio")).toEqual({ machine: "studio", pid: 52214 });
		expect(parsePeerAddress("52214@studio/Worker")).toEqual({ machine: "studio", pid: 52214, id: "Worker" });
		expect(parsePeerAddress("@studio")).toEqual({ machine: "studio" });
		expect(parsePeerAddress("@studio/Worker")).toEqual({ machine: "studio", id: "Worker" });
		expect(parsePeerAddress("Scout")).toBeUndefined();
		expect(parsePeerAddress("Parent.Child")).toBeUndefined();

		expect(formatPeerAddress({ pid: 12345 })).toBe("12345");
		expect(formatPeerAddress({ machine: "studio", pid: 52214 })).toBe("52214@studio");
		expect(formatPeerAddress({ machine: "studio", pid: 52214, id: "Worker" })).toBe("52214@studio/Worker");
		expect(formatPeerAddress({ machine: "studio" })).toBe("@studio");
	});
});

describe("Daemon agents <-> federation bridge", () => {
	it("bridges presence into remote_roster and routes bidirectional messages across machines", async () => {
		const nodeA = await createDaemonNode("macbook");
		const nodeB = await createDaemonNode("studio");

		await nodeA.fed.call(
			nodeA.ctx,
			"start",
			{
				displayName: "MacBook Pro",
				bindEndpoint: "127.0.0.1:0",
				advertiseHost: "127.0.0.1",
				identityFile: path.join(nodeA.ctx.stateDir, "identity.json"),
			},
			dummyClient,
			undefined,
		);
		const statusB = (await nodeB.fed.call(
			nodeB.ctx,
			"start",
			{
				displayName: "Studio Mac",
				bindEndpoint: "127.0.0.1:0",
				advertiseHost: "127.0.0.1",
				identityFile: path.join(nodeB.ctx.stateDir, "identity.json"),
			},
			dummyClient,
			undefined,
		)) as { local: { pairingEndpoint: string } };

		// Attach live OMP instances to each room BEFORE pairing so initial presence advertises them.
		const instA = attachFakeInstance(nodeA.room, 1001);
		instA.sendUp({
			t: "state",
			state: {
				project: "/repo/app",
				sessionFile: "/tmp/a.jsonl",
				cwd: "/repo/app",
				status: "idle",
				agents: [],
				title: "MacBook Session",
			},
		});
		const instB = attachFakeInstance(nodeB.room, 2002);
		instB.sendUp({
			t: "state",
			state: {
				project: "/repo/server",
				sessionFile: "/tmp/b.jsonl",
				cwd: "/repo/server",
				status: "idle",
				agents: [{ id: "Scout", status: "running", sessionFile: "/tmp/b-scout.jsonl" }],
				title: "Studio Session",
			},
		});

		// Pair via daemon RPCs.
		await nodeB.fed.call(nodeB.ctx, "window", {}, dummyClient, undefined);
		const initPending = (await nodeA.fed.call(
			nodeA.ctx,
			"pair",
			{ target: statusB.local.pairingEndpoint },
			dummyClient,
			undefined,
		)) as PendingApproval;
		const respPendingList = (await nodeB.fed.call(nodeB.ctx, "pending", {}, dummyClient, undefined)) as {
			pending: PendingApproval[];
		};
		const respPending = respPendingList.pending.find(item => item.pairingId === initPending.pairingId)!;
		expect(respPending.fingerprint).toBe(initPending.fingerprint);

		await nodeB.fed.call(
			nodeB.ctx,
			"approve",
			{ pairingId: respPending.pairingId, fingerprint: respPending.fingerprint },
			dummyClient,
			undefined,
		);
		await nodeA.fed.call(
			nodeA.ctx,
			"approve",
			{ pairingId: initPending.pairingId, fingerprint: initPending.fingerprint },
			dummyClient,
			undefined,
		);
		await nodeA.fed.call(nodeA.ctx, "confirm", { pairingId: initPending.pairingId }, dummyClient, undefined);

		// Wait until instA's remote_roster sees Studio Mac's PID 2002 and subagent Scout!
		const rosterMsg = await instA.waitFor("remote_roster", msg =>
			msg.machines.some(
				m =>
					m.alias === "studio-mac" &&
					m.online &&
					m.sessions.some(s => s.pid === 2002 && s.title === "Studio Session") &&
					m.sessions.some(s => s.pid === 2002 && s.agentId === "Scout"),
			),
		);
		expect(rosterMsg.machines[0]?.acl.message).toBe(false);

		// Before ACL grant: send_remote fails closed with a clear ACL error.
		instA.sendUp({
			t: "send_remote",
			id: "req-denied",
			machine: "studio-mac",
			toPid: 2002,
			to: "main",
			from: "main",
			body: "should fail before ACL",
		});
		const deniedReceipt = await instA.waitFor("receipt", msg => msg.id === "req-denied");
		expect(deniedReceipt.receipt.outcome).toBe("failed");
		expect(deniedReceipt.receipt.error).toMatch(/Message ACL is disabled/i);

		// Grant message ACL on both sides by machine alias!
		await nodeA.fed.call(nodeA.ctx, "acl", { peer: "studio-mac", message: true }, dummyClient, undefined);
		await nodeB.fed.call(nodeB.ctx, "acl", { peer: "macbook-pro", message: true }, dummyClient, undefined);

		// Send A (1001) -> B (2002) over mTLS and answer with a receipt from B.
		const deliverOnBPromise = instB.waitFor("deliver", msg => msg.body === "hello from macbook");
		instA.sendUp({
			t: "send_remote",
			id: "req-1",
			machine: "studio-mac",
			toPid: 2002,
			to: "main",
			from: "main",
			body: "hello from macbook",
		});
		const deliveredOnB = await deliverOnBPromise;
		expect(deliveredOnB).toMatchObject({
			fromMachine: "macbook-pro",
			fromPid: 1001,
			from: "main",
			to: "main",
			body: "hello from macbook",
		});
		instB.sendUp({ t: "receipt", id: deliveredOnB.id, receipt: { to: "main", outcome: "injected" } });

		const receiptOnA = await instA.waitFor("receipt", msg => msg.id === "req-1");
		expect(receiptOnA.receipt).toEqual({ to: "main", outcome: "injected" });

		// Reply B (2002) -> A using `@macbook-pro` shorthand (single live session on A).
		const deliverOnAPromise = instA.waitFor("deliver", msg => msg.body === "reply via shorthand");
		instB.sendUp({
			t: "send_remote",
			id: "req-2",
			machine: "macbook-pro",
			to: "main",
			from: "main",
			body: "reply via shorthand",
		});
		const deliveredOnA = await deliverOnAPromise;
		expect(deliveredOnA).toMatchObject({
			fromMachine: "studio-mac",
			fromPid: 2002,
			from: "main",
			to: "main",
			body: "reply via shorthand",
		});
		instA.sendUp({ t: "receipt", id: deliveredOnA.id, receipt: { to: "main", outcome: "woken" } });
		const receiptOnB = await instB.waitFor("receipt", msg => msg.id === "req-2");
		expect(receiptOnB.receipt).toEqual({ to: "main", outcome: "woken" });

		// Ambiguous `@macbook-pro` shorthand when 2 local sessions are live on A fails with PID list.
		const instA2 = attachFakeInstance(nodeA.room, 1002);
		instA2.sendUp({
			t: "state",
			state: { project: "/repo/other", sessionFile: null, status: "idle", agents: [] },
		});
		instB.sendUp({
			t: "send_remote",
			id: "req-ambiguous",
			machine: "macbook-pro",
			to: "main",
			from: "main",
			body: "who gets this?",
		});
		const ambiguousReceipt = await instB.waitFor("receipt", msg => msg.id === "req-ambiguous");
		expect(ambiguousReceipt.receipt.outcome).toBe("failed");
		expect(ambiguousReceipt.receipt.error).toContain("1001");
		expect(ambiguousReceipt.receipt.error).toContain("1002");
	});

	it("parses federated agent:// URLs cleanly in AgentProtocolHandler.locate", async () => {
		const handler = new AgentProtocolHandler();
		const settings = Settings.isolated({ "task.crossInstance": true, "task.peerMessaging": true });
		const ctx = { settings } as never;
		// Remote federated URLs must bypass local artifact file lookup (locate -> null).
		expect(await handler.locate(parseInternalUrl("agent://52214@studio"), ctx)).toBeNull();
		expect(await handler.locate(parseInternalUrl("agent://52214@studio/Scout"), ctx)).toBeNull();
		expect(await handler.locate(parseInternalUrl("agent://@studio"), ctx)).toBeNull();
	});

	it("keeps the daemon alive while federation is running and releases keepalive once stopped", async () => {
		const dir = await makeTempDir("omp-fed-keepalive-");
		const bridge = new AgentsRoomBridge();
		const mod = createFederationModule({ bridge, providersFactory: () => [] });
		const ctx = makeContext(dir);
		await mod.init(ctx);
		cleanups.push(() => mod.dispose());

		expect(mod.keepsDaemonAlive()).toBe(false);
		await mod.call(
			ctx,
			"start",
			{
				displayName: "keepalive-node",
				bindEndpoint: "127.0.0.1:0",
				advertiseHost: "127.0.0.1",
				identityFile: path.join(dir, "id.json"),
				mdns: false,
				tailscale: false,
			},
			dummyClient,
			undefined,
		);
		expect(mod.keepsDaemonAlive()).toBe(true);

		await mod.call(ctx, "stop", {}, dummyClient, undefined);
		expect(mod.keepsDaemonAlive()).toBe(false);
	});
});
