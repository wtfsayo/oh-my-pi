import { afterEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs";
import * as path from "node:path";
import type { PairAccess } from "../src/irc/federation/store";
import type { PairingOutcome } from "../src/irc/federation/service";
import { makeNode, stopTrackedNodes } from "./helpers/federation-test-helpers";

/**
 * Link test: drives two real `FederationService` instances through generated
 * sequences of operator actions and compares the real outcomes (pairing state,
 * active peer, stored ACL on each side) with the predictions of the Lean model
 * in `proofs/federation-pairing` (built as `fed-pair-model`).
 *
 * The model binary reads a scenario as JSON on stdin and prints the predicted
 * per-side outcomes as JSON. Build it first:
 *   cd proofs/federation-pairing && lake build fed-pair-model
 *
 * Only the public service API is used: `openPairingWindow`, `requestPair`,
 * `acceptPair`, `rejectPair`, `pairingOutcome`, `getRoster`, `listPending`.
 */

const MODEL_BIN = path.resolve(
	import.meta.dir,
	"../../../proofs/federation-pairing/.lake/build/bin/fed-pair-model",
);

interface ModelPairing {
	pairingId: string;
	state: string;
	by: string;
	peer?: string;
	acl?: { presence: boolean; message: boolean; revive: boolean };
}

interface ModelSide {
	pairings: ModelPairing[];
	activeCount: number;
	pendingCount: number;
}

interface ModelReport {
	I: ModelSide;
	R: ModelSide;
	clock: number;
}

interface Op {
	side: "I" | "R";
	op: "accept" | "reject" | "none";
	atMs: number;
	access?: PairAccess;
}

interface Scenario {
	name: string;
	bothInitiate?: boolean;
	pendingMs: number;
	confirmRetryMs: number;
	finalMs: number;
	ops: Op[];
}

function runModel(input: unknown): ModelReport {
	const proc = Bun.spawnSync([MODEL_BIN], {
		stdin: Buffer.from(JSON.stringify(input)),
		stdout: "pipe",
		stderr: "pipe",
	});
	if (proc.exitCode !== 0) {
		throw new Error(`model exited ${proc.exitCode}: ${proc.stderr.toString()}`);
	}
	return JSON.parse(proc.stdout.toString()) as ModelReport;
}

/** Deterministic PRNG so the generated sequences are reproducible. */
function mulberry32(seed: number): () => number {
	let a = seed >>> 0;
	return () => {
		a = (a + 0x6d2b79f5) >>> 0;
		let t = a;
		t = Math.imul(t ^ (t >>> 15), t | 1);
		t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
		return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
	};
}

const rand = mulberry32(0x5eed1234);

function randomAccess(): PairAccess {
	return { message: rand() < 0.5, revive: rand() < 0.5 };
}

/** The generated operator-action sequences (both orders where applicable). */
function generateScenarios(): Scenario[] {
	const gap = 120;
	const accept = (side: "I" | "R", atMs: number, access: PairAccess): Op => ({ side, op: "accept", atMs, access });
	const reject = (side: "I" | "R", atMs: number): Op => ({ side, op: "reject", atMs });
	const none = (side: "I" | "R", atMs: number): Op => ({ side, op: "none", atMs });
	const scenarios: Scenario[] = [];
	const base = { pendingMs: 1500, confirmRetryMs: 60, finalMs: 1200 };

	// 1-2. both accept, either order, random grants
	scenarios.push({ name: "both-accept I-first", ...base, ops: [accept("I", 0, randomAccess()), accept("R", gap, randomAccess())] });
	scenarios.push({ name: "both-accept R-first", ...base, ops: [accept("R", 0, randomAccess()), accept("I", gap, randomAccess())] });
	// 3-4. accept again with different grants before the peer answers: latest wins
	scenarios.push({
		name: "accept-again I then R",
		...base,
		ops: [accept("I", 0, randomAccess()), accept("I", gap, randomAccess()), accept("R", 2 * gap, randomAccess())],
	});
	scenarios.push({
		name: "accept-again R then I",
		...base,
		ops: [accept("R", 0, randomAccess()), accept("R", gap, randomAccess()), accept("I", 2 * gap, randomAccess())],
	});
	// 5-6. one accepts, the other rejects
	scenarios.push({ name: "I accepts, R rejects", ...base, ops: [accept("I", 0, randomAccess()), reject("R", gap)] });
	scenarios.push({ name: "R accepts, I rejects", ...base, ops: [accept("R", 0, randomAccess()), reject("I", gap)] });
	// 7-8. reject first, then the peer accepts (no activation possible)
	scenarios.push({ name: "I rejects, R accepts", ...base, ops: [reject("I", 0), accept("R", gap, randomAccess())] });
	scenarios.push({ name: "R rejects, I accepts", ...base, ops: [reject("R", 0), accept("I", gap, randomAccess())] });
	// 9-10. reject then accept on the same side: the accept is refused
	scenarios.push({ name: "I rejects then accepts", ...base, ops: [reject("I", 0), accept("I", gap, randomAccess())] });
	scenarios.push({ name: "R rejects then accepts", ...base, ops: [reject("R", 0), accept("R", gap, randomAccess())] });
	// 11. no answer: the pairing expires on both sides
	scenarios.push({
		name: "no answer expires",
		pendingMs: 400,
		confirmRetryMs: 60,
		finalMs: 900,
		ops: [none("I", 0), none("R", gap)],
	});
	// 12. accept then reject on the same side before the peer answers
	scenarios.push({ name: "I accepts then rejects", ...base, ops: [accept("I", 0, randomAccess()), reject("I", gap)] });
	// 13. both initiate: the tie-break keeps the same pairing on both machines
	scenarios.push({
		name: "both-initiate both-accept",
		...base,
		bothInitiate: true,
		ops: [accept("I", 0, randomAccess()), accept("R", gap, randomAccess())],
	});
	// 14. both initiate, only one side answers: retries until expiry
	scenarios.push({
		name: "both-initiate one-sided accept expires",
		pendingMs: 500,
		confirmRetryMs: 60,
		finalMs: 1000,
		bothInitiate: true,
		ops: [accept("I", 0, randomAccess()), none("R", gap)],
	});
	return scenarios;
}

const SCENARIOS = generateScenarios();

afterEach(async () => {
	await stopTrackedNodes();
});

/** Map a model pairing state to the expected real `PairingOutcome`. */
function expectedOutcome(model: ModelPairing, pidMap: Record<string, string>): PairingOutcome {
	switch (model.state) {
		case "active":
			return { state: "active", machineUuid: model.peer ?? "" };
		case "rejected-local":
			return { state: "rejected", by: "local" };
		case "rejected-remote":
			return { state: "rejected", by: "remote" };
		case "expired":
			return { state: "expired" };
		case "superseded":
			return { state: "superseded", by: pidMap[model.by] ?? model.by };
		case "pending":
			return { state: "pending" };
		default:
			return { state: "failed", error: "Unknown pairing" };
	}
}

async function driveScenario(scenario: Scenario, index: number): Promise<void> {
	const nodeI = await makeNode(`link${index}-I`, {
		extraServiceOptions: {
			timeouts: { pendingMs: scenario.pendingMs, confirmRetryMs: scenario.confirmRetryMs, connectMs: 5000 },
		},
	});
	const nodeR = await makeNode(`link${index}-R`, {
		extraServiceOptions: {
			timeouts: { pendingMs: scenario.pendingMs, confirmRetryMs: scenario.confirmRetryMs, connectMs: 5000 },
		},
	});
	const svcI = nodeI.service;
	const svcR = nodeR.service;
	const uuidI = nodeI.identity.machineUuid;
	const uuidR = nodeR.identity.machineUuid;

	// --- run the model on the same scenario ---
	const model = runModel({
		uuidI,
		uuidR,
		pendingMs: scenario.pendingMs,
		confirmRetryMs: scenario.confirmRetryMs,
		finalMs: scenario.finalMs,
		bothInitiate: scenario.bothInitiate ?? false,
		actions: scenario.ops.map(op => ({
			side: op.side,
			op: op.op,
			pairingId: "*",
			atMs: op.atMs,
			message: op.access?.message ?? false,
			revive: op.access?.revive ?? false,
		})),
	});

	// --- drive the real services ---
	nodeR.service.openPairingWindow();
	const pidMap: Record<string, string> = {};
	let t0 = Date.now();
	if (scenario.bothInitiate) {
		nodeI.service.openPairingWindow();
		const [pendingI, pendingR] = await Promise.all([
			svcI.requestPair(svcR.pairingEndpoint),
			svcR.requestPair(svcI.pairingEndpoint),
		]);
		pidMap["pid-A"] = pendingI.pairingId;
		pidMap["pid-B"] = pendingR.pairingId;
		t0 = Date.now();
	} else {
		const pending = await svcI.requestPair(svcR.pairingEndpoint);
		pidMap["pid-A"] = pending.pairingId;
		t0 = Date.now();
	}

	for (const op of scenario.ops) {
		const waitMs = t0 + op.atMs - Date.now();
		if (waitMs > 0) await Bun.sleep(waitMs);
		const service = op.side === "I" ? svcI : svcR;
		// "*" resolves to the side's live pending, like the model does.
		const live = service.listPending()[0]?.pairingId;
		if (op.op === "none" || live === undefined) continue;
		try {
			if (op.op === "accept") await service.acceptPair(live, op.access ?? { message: false, revive: false });
			else await service.rejectPair(live);
		} catch {
			// A real accept/reject on an unknown or expired pairing throws and
			// changes nothing; the model mirrors that as the identity step.
		}
	}

	// Let the confirm loop / transport settle, then compare.
	await Bun.sleep(scenario.finalMs);

	for (const side of ["I", "R"] as const) {
		const service = side === "I" ? svcI : svcR;
		const modelSide = model[side];
		const roster = service.getRoster();
		for (const m of modelSide.pairings) {
			const realPid = pidMap[m.pairingId];
			expect(realPid, `${scenario.name}: model pairing ${m.pairingId} has a real pid`).toBeDefined();
			const outcome = service.pairingOutcome(realPid);
			const expected = expectedOutcome(m, pidMap);
			expect(outcome, `${scenario.name} side ${side} pairing ${m.pairingId} outcome`).toEqual(expected);
			if (m.state === "active" && m.acl && m.peer) {
				const peer = roster.peers.find(p => p.machineUuid === m.peer);
				expect(peer, `${scenario.name} side ${side}: active peer ${m.peer} in roster`).toBeDefined();
				expect(peer?.acl, `${scenario.name} side ${side}: stored ACL`).toEqual(m.acl);
			}
		}
		expect(
			roster.peers.length,
			`${scenario.name} side ${side}: active peer count`,
		).toBe(modelSide.activeCount);
	}
}

describe("federation pairing model link", () => {
	if (!fs.existsSync(MODEL_BIN)) {
		it("model binary is built", () => {
			throw new Error(`missing ${MODEL_BIN}; run: cd proofs/federation-pairing && lake build fed-pair-model`);
		});
		return;
	}
	for (const [index, scenario] of SCENARIOS.entries()) {
		it(`${index + 1}. ${scenario.name}`, async () => {
			await driveScenario(scenario, index);
		}, 30_000);
	}
	it("states the number of generated sequences", () => {
		expect(SCENARIOS.length).toBeGreaterThan(0);
		console.log(`generated sequences: ${SCENARIOS.length}`);
	});
});
