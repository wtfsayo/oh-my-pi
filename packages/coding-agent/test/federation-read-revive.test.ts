import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { AgentsRoomBridge, RoomUnit } from "../src/daemon/modules/agents";
import { FederationDaemonModule } from "../src/daemon/modules/federation";
import type { ModuleClient, ModuleContext, ModuleTunnel } from "../src/daemon/module";
import { IrcBus, reviveLocalAgent } from "../src/irc/bus";
import { loadOrCreateIdentity } from "../src/irc/federation/identity";
import { MAX_REMOTE_READ_BYTES, sliceUtf8Chunks } from "../src/irc/federation/protocol";
import { FederationService, type IncomingAgentMessage } from "../src/irc/federation/service";
import type { MeshDown, MeshUp } from "../src/irc/mesh-protocol";
import { AgentLifecycleManager } from "../src/registry/agent-lifecycle";
import { AgentRegistry } from "../src/registry/agent-registry";
import type { AgentSessionHandle } from "../src/session/agent-session-handle";

const tempDirs: string[] = [];
const cleanups: Array<() => Promise<void> | void> = [];

async function makeTempDir(prefix = "omp-fed-v3-"): Promise<string> {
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

async function makePairedServices(options?: {
	capabilitiesA?: Array<"presence" | "message" | "revive">;
	capabilitiesB?: Array<"presence" | "message" | "revive">;
	messageHandlerB?: (
		msg: IncomingAgentMessage,
	) => Promise<{ outcome: "injected" | "woken" | "revived" | "failed"; error?: string }>;
	readHandlerB?: (req: {
		requestId: string;
		senderMachineUuid: string;
		target: string;
		segments?: string[];
	}) => Promise<{ content: string; contentType: string; notes?: string[] }>;
	reviveHandlerB?: (req: {
		requestId: string;
		senderMachineUuid: string;
		target: string;
		from: string;
		reason?: string;
	}) => Promise<{ outcome: "revived" | "already_live" | "failed"; status?: string; error?: string }>;
}) {
	const dir = await makeTempDir();
	const dirA = path.join(dir, "a");
	const dirB = path.join(dir, "b");
	const idA = await loadOrCreateIdentity({
		stateDir: dirA,
		displayName: "machine-a",
		listenEndpoint: "127.0.0.1:0",
		identityFile: path.join(dirA, "id.json"),
		...(options?.capabilitiesA ? { capabilities: options.capabilitiesA } : {}),
	});
	const idB = await loadOrCreateIdentity({
		stateDir: dirB,
		displayName: "machine-b",
		listenEndpoint: "127.0.0.1:0",
		identityFile: path.join(dirB, "id.json"),
		...(options?.capabilitiesB ? { capabilities: options.capabilitiesB } : {}),
	});

	const a = await FederationService.create({
		stateDir: dirA,
		identity: idA,
		bindEndpoint: "127.0.0.1:0",
		advertiseHost: "127.0.0.1",
	});
	const b = await FederationService.create({
		stateDir: dirB,
		identity: idB,
		bindEndpoint: "127.0.0.1:0",
		advertiseHost: "127.0.0.1",
		messageHandler: options?.messageHandlerB,
		readHandler: options?.readHandlerB,
		reviveHandler: options?.reviveHandlerB,
	});
	await a.start();
	await b.start();
	cleanups.push(
		() => a.stop(),
		() => b.stop(),
	);

	b.openPairingWindow();
	const pending = await a.requestPair(b.pairingEndpoint);
	await a.approve(pending.pairingId, pending.fingerprint);
	await b.approve(pending.pairingId, pending.fingerprint);
	await a.confirmPair(pending.pairingId);
	return { a, b };
}

describe("federation remote transcript streaming", () => {
	it("slices multibyte UTF-8 text on code-point boundaries without splitting surrogate pairs", () => {
		const emoji = "🚀".repeat(50); // 4 bytes each = 200 bytes
		const chunks = sliceUtf8Chunks(emoji, 10);
		for (const chunk of chunks) {
			expect(Buffer.byteLength(chunk, "utf8")).toBeLessThanOrEqual(10);
			expect(chunk).not.toMatch(/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/);
		}
		expect(chunks.join("")).toBe(emoji);
	});

	it("streams >80 KiB UTF-8 remote output across multiple signed chunks and enforces message ACL", async () => {
		// >80 KiB payload with multibyte Unicode ensures at least 3 chunks at 32 KiB max chunk size.
		const largeContent = Array.from(
			{ length: 1_400 },
			(_, i) => `line-${i}: 🚀 federated transcript payload — alpha/beta\n`,
		).join("");
		expect(Buffer.byteLength(largeContent, "utf8")).toBeGreaterThan(80 * 1024);

		const seenRequests: Array<{ target: string; segments?: string[] }> = [];
		const { a, b } = await makePairedServices({
			readHandlerB: async req => {
				seenRequests.push({ target: req.target, segments: req.segments });
				if (req.segments && req.segments.join("/") === "meta/version") {
					return { content: '"3.0.0"', contentType: "application/json", notes: ["Extracted: /meta/version"] };
				}
				return {
					content: largeContent,
					contentType: "text/markdown",
					notes: ["Source: WorkerA.md"],
				};
			},
		});

		// Fail closed while acl.message is false.
		await expect(a.readRemoteAgent(b.identity.machineUuid, "WorkerA")).rejects.toThrow(/Message ACL is disabled/i);
		await a.setPeerAcl(b.identity.machineUuid, { message: true });
		await expect(a.readRemoteAgent(b.identity.machineUuid, "WorkerA")).rejects.toThrow(/Message ACL is disabled/i);

		await b.setPeerAcl(a.identity.machineUuid, { message: true });

		const observedChunks: Array<{ seq: number; done: boolean; bytes: number }> = [];
		const result = await a.readRemoteAgent(b.identity.machineUuid, "WorkerA", {
			onChunk: (chunk, seq, done) => {
				observedChunks.push({ seq, done, bytes: Buffer.byteLength(chunk, "utf8") });
			},
		});

		expect(observedChunks.length).toBeGreaterThanOrEqual(3);
		expect(observedChunks.map(c => c.seq)).toEqual(observedChunks.map((_, i) => i + 1));
		expect(observedChunks.at(-1)?.done).toBe(true);
		expect(result.content).toBe(largeContent);
		expect(result.contentType).toBe("text/markdown");
		expect(result.notes).toEqual(["Source: WorkerA.md"]);

		// JSON path extraction segments pass through cleanly.
		const extracted = await a.readRemoteAgent(b.identity.machineUuid, "WorkerA", {
			segments: ["meta", "version"],
		});
		expect(extracted.content).toBe('"3.0.0"');
		expect(extracted.contentType).toBe("application/json");
		expect(seenRequests.at(-1)).toEqual({ target: "WorkerA", segments: ["meta", "version"] });
	});

	it("rejects remote outputs exceeding MAX_REMOTE_READ_BYTES", async () => {
		const oversized = "x".repeat(MAX_REMOTE_READ_BYTES + 128);
		const { a, b } = await makePairedServices({
			readHandlerB: async () => ({ content: oversized, contentType: "text/plain" }),
		});
		await a.setPeerAcl(b.identity.machineUuid, { message: true });
		await b.setPeerAcl(a.identity.machineUuid, { message: true });

		await expect(a.readRemoteAgent(b.identity.machineUuid, "HugeAgent")).rejects.toThrow(/exceeds maximum size/i);
	});
});

describe("federation remote revive and IrcBus ACL gating", () => {
	it("enforces both revive capability and acl.revive fail-closed, then revives a parked agent via AgentLifecycleManager", async () => {
		const registry = new AgentRegistry();
		const lifecycle = new AgentLifecycleManager(registry);
		const bus = new IrcBus(registry, lifecycle);

		let disposeCount = 0;
		let reviveCount = 0;
		const makeFakeSession = (label: string): AgentSessionHandle =>
			({
				instanceKey: label,
				messages: [],
				deliverIrcMessage: async () => "woken",
				dispose: async () => {
					disposeCount++;
				},
			}) as unknown as AgentSessionHandle;

		const initialSession = makeFakeSession("initial");
		registry.register({
			id: "WorkerParked",
			displayName: "WorkerParked",
			kind: "sub",
			status: "idle",
			session: initialSession,
			sessionFile: "/tmp/fake-worker.jsonl",
		});
		lifecycle.adopt("WorkerParked", {
			idleTtlMs: 0,
			revive: async () => {
				reviveCount++;
				return makeFakeSession(`revived-${reviveCount}`);
			},
		});
		await lifecycle.park("WorkerParked");
		expect(registry.get("WorkerParked")?.status).toBe("parked");
		expect(disposeCount).toBe(1);

		const { a, b } = await makePairedServices({
			messageHandlerB: async incoming => {
				const receipt = await bus.send({
					from: incoming.from,
					to: incoming.to,
					body: incoming.body,
					localOnly: true,
					allowRevive: incoming.allowRevive,
				});
				return { outcome: receipt.outcome, error: receipt.error };
			},
			reviveHandlerB: async incoming => reviveLocalAgent(incoming.target, registry, lifecycle),
		});

		// Enable message ACL only (revive ACL stays false by default).
		await a.setPeerAcl(b.identity.machineUuid, { message: true });
		await b.setPeerAcl(a.identity.machineUuid, { message: true });

		// 1) Explicit revive fails closed when acl.revive is false.
		await expect(a.reviveRemoteAgent(b.identity.machineUuid, "WorkerParked", "operator")).rejects.toThrow(
			/Revive ACL is disabled/i,
		);

		// 2) Implicit revive via message delivery ALSO fails closed when acl.revive is false!
		const blockedMsg = await a.sendMessage(b.identity.machineUuid, "WorkerParked", "operator", "wake up?");
		expect(blockedMsg.outcome).toBe("failed");
		expect(blockedMsg.error).toMatch(/revive ACL is disabled/i);
		expect(registry.get("WorkerParked")?.status).toBe("parked");
		expect(reviveCount).toBe(0);

		// 3) Enable acl.revive on sender only -> still blocked by responder!
		await a.setPeerAcl(b.identity.machineUuid, { revive: true });
		await expect(a.reviveRemoteAgent(b.identity.machineUuid, "WorkerParked", "operator")).rejects.toThrow(
			/Revive ACL is disabled/i,
		);
		expect(reviveCount).toBe(0);

		// 4) Enable acl.revive on both -> remote revive brings parked agent back to live!
		await b.setPeerAcl(a.identity.machineUuid, { revive: true });
		const revived = await a.reviveRemoteAgent(
			b.identity.machineUuid,
			"WorkerParked",
			"operator",
			"needed for review",
		);
		expect(revived.outcome).toBe("revived");
		expect(revived.status).toBe("idle");
		expect(reviveCount).toBe(1);
		expect(registry.get("WorkerParked")?.status).toBe("idle");

		// 5) Subsequent remote revive on already-live agent reports already_live cleanly.
		const already = await a.reviveRemoteAgent(b.identity.machineUuid, "WorkerParked", "operator");
		expect(already.outcome).toBe("already_live");
		expect(reviveCount).toBe(1);

		await lifecycle.release("WorkerParked");
	});

	it("rejects remote revive when peer identity does not advertise revive capability", async () => {
		const { a, b } = await makePairedServices({
			capabilitiesB: ["presence", "message"],
			reviveHandlerB: async () => ({ outcome: "revived", status: "idle" }),
		});
		await a.setPeerAcl(b.identity.machineUuid, { message: true, revive: true });
		await b.setPeerAcl(a.identity.machineUuid, { message: true, revive: true });

		await expect(a.reviveRemoteAgent(b.identity.machineUuid, "WorkerA", "operator")).rejects.toThrow(
			/does not advertise revive capability/i,
		);
	});
});

function createFakeTunnel(
	pid: number,
	onSendDown: (msg: MeshDown) => void,
): {
	tunnel: ModuleTunnel;
	pushUp: (msg: MeshUp) => void;
} {
	let onData: ((chunk: Uint8Array) => void) | undefined;
	let onClose: ((reason: string | null) => void) | undefined;
	const encoder = new TextEncoder();
	const tunnel: ModuleTunnel = {
		client: { connectionId: `client-${pid}`, pid, build: "test" },
		start(data, close) {
			onData = data;
			onClose = close;
		},
		send(data) {
			const text = typeof data === "string" ? data : new TextDecoder().decode(data);
			for (const line of text.split("\n")) {
				if (!line.trim()) continue;
				onSendDown(JSON.parse(line) as MeshDown);
			}
			return true;
		},
		drained: () => Promise.resolve(),
		close() {
			onClose?.(null);
		},
	};
	return {
		tunnel,
		pushUp(msg) {
			onData?.(encoder.encode(`${JSON.stringify(msg)}\n`));
		},
	};
}

describe("daemon RoomUnit <-> FederationDaemonModule bridge for read and revive", () => {
	it("routes read_remote and revive_remote across two paired daemon nodes", async () => {
		const dir = await makeTempDir("omp-fed-bridge-");
		const bridgeA = new AgentsRoomBridge();
		const bridgeB = new AgentsRoomBridge();
		const roomA = new RoomUnit(bridgeA);
		const roomB = new RoomUnit(bridgeB);
		const modA = new FederationDaemonModule({ bridge: bridgeA, providersFactory: () => [] });
		const modB = new FederationDaemonModule({ bridge: bridgeB, providersFactory: () => [] });
		const makeCtx = (stateDir: string): ModuleContext => ({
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
		});
		const ctxA = makeCtx(path.join(dir, "state-a"));
		const ctxB = makeCtx(path.join(dir, "state-b"));
		const fakeClient: ModuleClient = { connectionId: "cli", pid: process.pid, build: "test" };

		await modA.init(ctxA);
		await modB.init(ctxB);
		cleanups.push(
			() => modA.dispose(),
			() => modB.dispose(),
			() => roomA.stop("test"),
			() => roomB.stop("test"),
		);

		await modA.call(
			ctxA,
			"start",
			{
				displayName: "node-alpha",
				bindEndpoint: "127.0.0.1:0",
				advertiseHost: "127.0.0.1",
				identityFile: path.join(dir, "id-a.json"),
				mdns: false,
				tailscale: false,
			},
			fakeClient,
			undefined,
		);
		const statusB = (await modB.call(
			ctxB,
			"start",
			{
				displayName: "node-beta",
				bindEndpoint: "127.0.0.1:0",
				advertiseHost: "127.0.0.1",
				identityFile: path.join(dir, "id-b.json"),
				mdns: false,
				tailscale: false,
			},
			fakeClient,
			undefined,
		)) as { local: { pairingEndpoint: string; machineUuid: string } };

		await modB.call(ctxB, "window", {}, fakeClient, undefined);
		const pending = (await modA.call(
			ctxA,
			"pair",
			{ target: statusB.local.pairingEndpoint },
			fakeClient,
			undefined,
		)) as {
			pairingId: string;
			fingerprint: string;
		};
		await modA.call(
			ctxA,
			"approve",
			{ pairingId: pending.pairingId, fingerprint: pending.fingerprint },
			fakeClient,
			undefined,
		);
		await modB.call(
			ctxB,
			"approve",
			{ pairingId: pending.pairingId, fingerprint: pending.fingerprint },
			fakeClient,
			undefined,
		);
		await modA.call(ctxA, "confirm", { pairingId: pending.pairingId }, fakeClient, undefined);

		const statusA = (await modA.call(ctxA, "status", {}, fakeClient, undefined)) as {
			local: { machineUuid: string };
		};
		await modA.call(
			ctxA,
			"acl",
			{ peer: statusB.local.machineUuid, message: true, revive: true },
			fakeClient,
			undefined,
		);
		await modB.call(
			ctxB,
			"acl",
			{ peer: statusA.local.machineUuid, message: true, revive: true },
			fakeClient,
			undefined,
		);

		// Attach simulated instance 2001 on Node B answering read_local and revive_local.
		const instB = createFakeTunnel(2001, msg => {
			if (msg.t === "read_local") {
				instB.pushUp({
					t: "read_result",
					id: msg.id,
					result: {
						ok: true,
						content: `streamed:${msg.target}:${(msg.segments ?? []).join("/")}`,
						contentType: "text/markdown",
						notes: ["from-instance-2001"],
					},
				});
			} else if (msg.t === "revive_local") {
				instB.pushUp({
					t: "revive_result",
					id: msg.id,
					result: { outcome: "revived", status: "idle" },
				});
			}
		});
		roomB.attach(instB.tunnel);

		// Attach simulated instance 1001 on Node A sending read_remote and revive_remote.
		const readDeferred = Promise.withResolvers<Extract<MeshDown, { t: "read_result" }>>();
		const reviveDeferred = Promise.withResolvers<Extract<MeshDown, { t: "revive_result" }>>();
		const instA = createFakeTunnel(1001, msg => {
			if (msg.t === "read_result") readDeferred.resolve(msg);
			if (msg.t === "revive_result") reviveDeferred.resolve(msg);
		});
		roomA.attach(instA.tunnel);

		instA.pushUp({
			t: "read_remote",
			id: "read-1",
			machine: "node-beta",
			toPid: 2001,
			target: "WorkerZ",
			segments: ["report", "summary"],
		});
		const readMsg = await readDeferred.promise;
		expect(readMsg.id).toBe("read-1");
		expect(readMsg.result).toEqual({
			ok: true,
			content: "streamed:WorkerZ:report/summary",
			contentType: "text/markdown",
			notes: ["from-instance-2001"],
		});

		instA.pushUp({
			t: "revive_remote",
			id: "revive-1",
			machine: "node-beta",
			toPid: 2001,
			target: "WorkerZ",
			from: "main",
			reason: "resume work",
		});
		const reviveMsg = await reviveDeferred.promise;
		expect(reviveMsg.id).toBe("revive-1");
		expect(reviveMsg.result).toEqual({ outcome: "revived", status: "idle" });
	});
});
