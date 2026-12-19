import { describe, expect, it } from "bun:test";
import type {
	FederationMachineSummary,
	FederationPairCandidate,
	FederationPairStatus,
	FederationStatusSnapshot,
} from "../src/daemon/modules/federation";
import {
	formatFederationState,
	peerRefusalLine,
	runPairFlow,
	type FederationCall,
	type PairFlowUi,
} from "../src/commands/federation-pair-flow";

const PAIR = "omp federation pair";

type PairView = Omit<FederationPairStatus, "revision">;

const PEER = {
	displayName: "studio",
	machineUuid: "uuid-studio-0000001",
	alias: "studio",
	endpoint: "10.0.0.2:44270",
};

const CODE_VIEW: PairView = { phase: "code", peer: PEER, pairingId: "p1", code: "482913", expiresAt: 2 };

/** Resolves undefined when `signal` aborts, the way both real front ends settle a question. */
function holdUntilAbort(signal: AbortSignal): Promise<undefined> {
	if (signal.aborted) return Promise.resolve(undefined);
	return new Promise(resolve => signal.addEventListener("abort", () => resolve(undefined), { once: true }));
}

function pairAccess(params: Record<string, unknown> | undefined): { message: boolean; revive: boolean } {
	const raw = params?.access;
	if (!raw || typeof raw !== "object" || !("message" in raw) || !("revive" in raw)) {
		return { message: false, revive: false };
	}
	return { message: raw.message === true, revive: raw.revive === true };
}

/**
 * The daemon's pairing session, scripted: `setView` publishes a new status (bumping the revision and
 * waking long-polling `pair_status` calls, as the daemon does), `afterAnswer` and `afterChoose` queue
 * the views those calls move through. A `pair_answer` for a pairing ID that is no longer current is
 * refused the way the daemon refuses it.
 */
class FakeDaemon {
	status: FederationPairStatus;
	readonly calls: Array<{ method: string; params: Record<string, unknown> | undefined }> = [];
	readonly afterAnswer: PairView[] = [];
	readonly afterChoose: PairView[] = [];
	readonly #waiters = new Set<() => void>();

	constructor(view: PairView) {
		this.status = { ...view, revision: 1 };
	}

	setView(view: PairView): void {
		this.status = { ...view, revision: this.status.revision + 1 };
		for (const wake of this.#waiters) wake();
	}

	readonly call: FederationCall = async <T>(method: string, params?: Record<string, unknown>): Promise<T> => {
		this.calls.push({ method, params });
		switch (method) {
			case "pair":
				return this.status as T;
			case "pair_status": {
				const after = typeof params?.afterRevision === "number" ? params.afterRevision : undefined;
				if (after === undefined || this.status.revision > after) return this.status as T;
				await new Promise<void>(resolve => {
					const wake = () => {
						this.#waiters.delete(wake);
						resolve();
					};
					this.#waiters.add(wake);
					// A dropped wake must not hang the test; the real daemon answers within waitMs too.
					setTimeout(wake, 20);
				});
				return this.status as T;
			}
			case "pair_choose": {
				const next = this.afterChoose.shift();
				if (next) this.setView(next);
				return this.status as T;
			}
			case "pair_answer": {
				if (params?.pairingId !== this.status.pairingId) {
					throw new Error("That pairing is no longer the one being shown.");
				}
				if (params?.accept === false) {
					this.setView({ phase: "failed", reason: "rejected_here", error: "You declined the pairing." });
				} else {
					this.setView(
						this.afterAnswer.shift() ?? {
							phase: "waiting",
							peer: this.status.peer,
							pairingId: this.status.pairingId,
							code: this.status.code,
							access: pairAccess(params),
						},
					);
				}
				return this.status as T;
			}
			case "pair_cancel":
				if (this.status.phase !== "paired" && this.status.phase !== "failed") {
					this.setView({ phase: "failed", reason: "cancelled", error: "Pairing cancelled." });
				}
				return this.status as T;
			default:
				throw new Error(`Unexpected method ${method}`);
		}
	};

	answers(): Array<Record<string, unknown> | undefined> {
		return this.calls.filter(call => call.method === "pair_answer").map(call => call.params);
	}

	count(method: string): number {
		return this.calls.filter(call => call.method === method).length;
	}
}

interface UiHandlers {
	progress?: (
		text: string,
		hint: string | undefined,
		signal: AbortSignal,
		call: number,
	) => Promise<"cancel" | undefined>;
	chooseMachine?: (
		candidates: readonly FederationPairCandidate[],
		signal: AbortSignal,
		call: number,
	) => Promise<FederationPairCandidate | undefined>;
	confirmCode?: (peer: string, code: string, signal: AbortSignal, call: number) => Promise<boolean | undefined>;
	askAccess?: (
		kind: "message" | "revive",
		peer: string,
		preselected: boolean,
		signal: AbortSignal,
		call: number,
	) => Promise<boolean | undefined>;
}

/** The operator's side, scripted per question; defaults answer yes to the code and keep the preselected access. */
class FakeUi implements PairFlowUi {
	readonly progressCalls: Array<{ text: string; hint: string | undefined }> = [];
	readonly chooseCalls: Array<readonly FederationPairCandidate[]> = [];
	readonly codeCalls: Array<{ peer: string; code: string }> = [];
	readonly accessCalls: Array<{ kind: string; peer: string; preselected: boolean }> = [];

	constructor(private readonly handlers: UiHandlers = {}) {}

	progress(text: string, hint: string | undefined, signal: AbortSignal): Promise<"cancel" | undefined> {
		this.progressCalls.push({ text, hint });
		const handler = this.handlers.progress;
		return handler ? handler(text, hint, signal, this.progressCalls.length) : holdUntilAbort(signal);
	}

	chooseMachine(
		candidates: readonly FederationPairCandidate[],
		signal: AbortSignal,
	): Promise<FederationPairCandidate | undefined> {
		this.chooseCalls.push(candidates);
		const handler = this.handlers.chooseMachine;
		return handler ? handler(candidates, signal, this.chooseCalls.length) : Promise.resolve(candidates[0]);
	}

	confirmCode(peer: string, code: string, signal: AbortSignal): Promise<boolean | undefined> {
		this.codeCalls.push({ peer, code });
		const handler = this.handlers.confirmCode;
		return handler ? handler(peer, code, signal, this.codeCalls.length) : Promise.resolve(true);
	}

	askAccess(
		kind: "message" | "revive",
		peer: string,
		preselected: boolean,
		signal: AbortSignal,
	): Promise<boolean | undefined> {
		this.accessCalls.push({ kind, peer, preselected });
		const handler = this.handlers.askAccess;
		return handler ? handler(kind, peer, preselected, signal, this.accessCalls.length) : Promise.resolve(preselected);
	}
}

describe("runPairFlow", () => {
	it("goes straight from searching to the code question with one machine and pairs with the default access", async () => {
		const daemon = new FakeDaemon({ phase: "searching", expiresAt: 1 });
		daemon.setView(CODE_VIEW);
		daemon.afterAnswer.push({ phase: "paired", peer: PEER, access: { message: true, revive: false } });
		const ui = new FakeUi();

		const result = await runPairFlow(daemon.call, ui, { pairCommand: PAIR });

		expect(ui.chooseCalls).toHaveLength(0);
		expect(ui.codeCalls).toEqual([{ peer: "studio", code: "482913" }]);
		expect(ui.accessCalls).toEqual([
			{ kind: "message", peer: "studio", preselected: true },
			{ kind: "revive", peer: "studio", preselected: false },
		]);
		expect(daemon.answers()).toEqual([{ pairingId: "p1", accept: true, access: { message: true, revive: false } }]);
		expect(result.status.phase).toBe("paired");
		expect(result.lines).toEqual([
			"Paired with studio.",
			"Messages with studio are allowed here. Waking parked agents is off.",
			"They work once studio allows messages too.",
			"Reach it at agent://@studio.",
		]);
	});

	it("asks which machine when several are found and pairs with the chosen one", async () => {
		const candidates: FederationPairCandidate[] = [
			{ endpoint: "10.0.0.2:44270", displayName: "studio", machineUuid: "uuid-studio-0000001", source: "mdns" },
			{ endpoint: "10.0.0.3:44270", displayName: "laptop", machineUuid: "uuid-laptop-0000002", source: "tailscale" },
		];
		const daemon = new FakeDaemon({ phase: "searching", expiresAt: 1 });
		daemon.setView({ phase: "choose", candidates, expiresAt: 2 });
		daemon.afterChoose.push(CODE_VIEW);
		daemon.afterAnswer.push({ phase: "paired", peer: PEER, access: { message: true, revive: true } });
		const ui = new FakeUi({ chooseMachine: picked => Promise.resolve(picked[1]) });

		const result = await runPairFlow(daemon.call, ui, { pairCommand: PAIR });

		expect(ui.chooseCalls).toEqual([candidates]);
		expect(daemon.calls.filter(call => call.method === "pair_choose").map(call => call.params)).toEqual([
			{ endpoint: "10.0.0.3:44270" },
		]);
		expect(result.lines).toEqual([
			"Paired with studio.",
			"Messages with studio are allowed here and can wake parked agents.",
			"They work once studio allows messages too.",
			"Reach it at agent://@studio.",
		]);
	});

	it("sends accept: false when the code check is refused", async () => {
		const daemon = new FakeDaemon({ phase: "searching", expiresAt: 1 });
		daemon.setView(CODE_VIEW);
		const ui = new FakeUi({ confirmCode: () => Promise.resolve(false) });

		const result = await runPairFlow(daemon.call, ui, { pairCommand: PAIR });

		expect(daemon.answers()).toEqual([{ pairingId: "p1", accept: false }]);
		expect(ui.accessCalls).toHaveLength(0);
		expect(result.lines).toEqual(["Pairing cancelled. Nothing was saved."]);
	});

	it("skips the waking question when messages are refused", async () => {
		const daemon = new FakeDaemon({ phase: "searching", expiresAt: 1 });
		daemon.setView(CODE_VIEW);
		daemon.afterAnswer.push({ phase: "paired", peer: PEER, access: { message: false, revive: false } });
		const ui = new FakeUi({ askAccess: kind => Promise.resolve(kind === "revive") });

		const result = await runPairFlow(daemon.call, ui, { pairCommand: PAIR });

		expect(ui.accessCalls).toEqual([{ kind: "message", peer: "studio", preselected: true }]);
		expect(daemon.answers()).toEqual([{ pairingId: "p1", accept: true, access: { message: false, revive: false } }]);
		expect(result.lines).toEqual([
			"Paired with studio.",
			"Messages with studio are off here. Change it with omp federation acl studio --message.",
		]);
	});

	it("aborts the code question when the pairing ID changes and never answers the old ID", async () => {
		const daemon = new FakeDaemon({ phase: "searching", expiresAt: 1 });
		daemon.setView(CODE_VIEW);
		daemon.afterAnswer.push({ phase: "paired", peer: PEER, access: { message: true, revive: false } });
		const ui = new FakeUi({
			confirmCode: (peer, code, signal, call) => {
				if (call === 1) {
					// Both machines initiated at once; the tie-break replaces the pairing mid-question.
					daemon.setView({ ...CODE_VIEW, pairingId: "p2", code: "222222" });
					return holdUntilAbort(signal);
				}
				return Promise.resolve(true);
			},
		});

		const result = await runPairFlow(daemon.call, ui, { pairCommand: PAIR });

		expect(ui.codeCalls).toEqual([
			{ peer: "studio", code: "482913" },
			{ peer: "studio", code: "222222" },
		]);
		expect(daemon.answers()).toEqual([{ pairingId: "p2", accept: true, access: { message: true, revive: false } }]);
		expect(result.status.phase).toBe("paired");
	});

	it("cancels the session when the operator cancels during searching", async () => {
		const daemon = new FakeDaemon({ phase: "searching", expiresAt: 1 });
		const ui = new FakeUi({ progress: () => Promise.resolve("cancel") });

		const result = await runPairFlow(daemon.call, ui, { pairCommand: PAIR });

		expect(daemon.count("pair_cancel")).toBe(1);
		expect(daemon.answers()).toHaveLength(0);
		expect(result.lines).toEqual(["Pairing cancelled. Nothing was saved."]);
	});

	it("cancels the session when the operator cancels while waiting for the other side", async () => {
		const daemon = new FakeDaemon({ phase: "searching", expiresAt: 1 });
		daemon.setView(CODE_VIEW);
		const ui = new FakeUi({
			progress: (text, hint, signal) =>
				text === "Waiting for studio to answer." ? Promise.resolve("cancel") : holdUntilAbort(signal),
		});

		const result = await runPairFlow(daemon.call, ui, { pairCommand: PAIR });

		expect(daemon.answers()).toEqual([{ pairingId: "p1", accept: true, access: { message: true, revive: false } }]);
		expect(daemon.count("pair_cancel")).toBe(1);
		expect(result.lines).toEqual(["Pairing cancelled. Nothing was saved."]);
	});

	it("cancels the session when the operator's own signal aborts", async () => {
		const daemon = new FakeDaemon({ phase: "searching", expiresAt: 1 });
		const outer = new AbortController();
		const ui = new FakeUi({
			progress: (text, hint, signal) => {
				outer.abort();
				return holdUntilAbort(signal);
			},
		});

		const result = await runPairFlow(daemon.call, ui, { pairCommand: PAIR, signal: outer.signal });

		expect(daemon.count("pair_cancel")).toBe(1);
		expect(result.lines).toEqual(["Pairing cancelled. Nothing was saved."]);
	});

	it("prints the approved lines when the other side cancelled", async () => {
		const daemon = new FakeDaemon({ phase: "searching", expiresAt: 1 });
		daemon.setView(CODE_VIEW);
		const ui = new FakeUi({
			progress: (text, hint, signal) => {
				if (text === "Waiting for studio to answer.") {
					daemon.setView({ phase: "failed", reason: "rejected_there", error: "studio declined the pairing." });
				}
				return holdUntilAbort(signal);
			},
		});

		const result = await runPairFlow(daemon.call, ui, { pairCommand: PAIR });

		expect(result.lines).toEqual(["studio cancelled the pairing. Nothing was saved."]);
	});

	it("prints the approved lines when the window closed after a code was shown", async () => {
		const daemon = new FakeDaemon({ phase: "searching", expiresAt: 1 });
		daemon.setView(CODE_VIEW);
		const ui = new FakeUi({
			confirmCode: (peer, code, signal, call) => {
				if (call === 1) {
					daemon.setView({
						phase: "failed",
						reason: "expired",
						error: "The pairing timed out before both machines answered.",
					});
					return holdUntilAbort(signal);
				}
				return Promise.resolve(true);
			},
		});

		const result = await runPairFlow(daemon.call, ui, { pairCommand: PAIR });

		expect(daemon.answers()).toHaveLength(0);
		expect(result.lines).toEqual([
			"No answer from studio before the pairing window closed. Nothing was saved.",
			`Run ${PAIR} to try again.`,
		]);
	});

	it("prints the approved lines when the window closed with no machine found", async () => {
		const daemon = new FakeDaemon({ phase: "searching", expiresAt: 1 });
		const ui = new FakeUi({
			progress: (text, hint, signal, call) => {
				if (call === 1) {
					daemon.setView({
						phase: "failed",
						reason: "expired",
						error: "No machine answered before the pairing window closed.",
					});
				}
				return holdUntilAbort(signal);
			},
		});

		const result = await runPairFlow(daemon.call, ui, { pairCommand: PAIR });

		expect(result.lines).toEqual([
			"No other machine entered pairing mode. Nothing was saved.",
			`Run ${PAIR} to try again.`,
		]);
	});

	it("prints the daemon's error line and the retry hint on other failures", async () => {
		const daemon = new FakeDaemon({ phase: "searching", expiresAt: 1 });
		const ui = new FakeUi({
			progress: (text, hint, signal, call) => {
				if (call === 1)
					daemon.setView({ phase: "failed", reason: "error", error: "Federation stopped on this machine." });
				return holdUntilAbort(signal);
			},
		});

		const result = await runPairFlow(daemon.call, ui, { pairCommand: PAIR });

		expect(result.lines).toEqual(["Federation stopped on this machine.", `Run ${PAIR} to try again.`]);
	});

	it("shows the found machine that is not in pairing mode while searching", async () => {
		const daemon = new FakeDaemon({ phase: "searching", expiresAt: 1 });
		const ui = new FakeUi({
			progress: (text, hint, signal, call) => {
				if (call === 2) daemon.setView({ phase: "failed", reason: "expired" });
				return holdUntilAbort(signal);
			},
		});

		const flow = runPairFlow(daemon.call, ui, { pairCommand: PAIR });
		daemon.setView({
			phase: "searching",
			expiresAt: 2,
			found: { displayName: "studio" },
			hint: "Run `omp federation pair` on studio.",
		});
		await flow;

		expect(ui.progressCalls).toEqual([
			{
				text: "Looking for another machine in pairing mode.",
				hint: "Run omp federation pair on the other machine.",
			},
			{ text: "Found studio, but it is not in pairing mode.", hint: "Run omp federation pair on studio." },
		]);
	});
});

describe("peerRefusalLine", () => {
	it("names the command that lifts a peer's message or waking refusal", () => {
		expect(peerRefusalLine("studio", "macro", "federation_rejected: Message ACL is disabled for this peer")).toBe(
			"studio has messages with this machine turned off. Allow them on studio with omp federation acl macro --message.",
		);
		expect(peerRefusalLine("studio", "macro", "federation_rejected: Revive ACL is disabled for this peer")).toBe(
			"studio does not let this machine wake its agents. Allow it on studio with omp federation acl macro --revive.",
		);
	});

	it("passes on any other refusal as the peer worded it, and local errors unchanged", () => {
		expect(peerRefusalLine("studio", "macro", "federation_rejected: Message replay detected")).toBe(
			"studio refused the request: Message replay detected",
		);
		expect(peerRefusalLine("studio", "macro", "Federation connection timed out")).toBe(
			"Federation connection timed out",
		);
	});
});

describe("formatFederationState", () => {
	const snapshot = (over: Partial<FederationStatusSnapshot>): FederationStatusSnapshot => ({
		state: "off",
		running: false,
		stateDir: "/tmp/federation-test",
		config: { enabled: false },
		peers: [],
		machines: [],
		pendingCount: 0,
		...over,
	});

	const local = {
		machineUuid: "uuid-local-00000001",
		alias: "macro",
		displayName: "macro",
		pairingEndpoint: "10.0.0.1:44270",
		federationEndpoint: "10.0.0.1:44271",
		bootstrapEpoch: 1,
	};

	const machine = (over: Partial<FederationMachineSummary>): FederationMachineSummary => ({
		machineUuid: "uuid-studio-0000001",
		alias: "studio",
		displayName: "studio",
		online: true,
		messaging: true,
		revive: false,
		sessions: 0,
		...over,
	});

	it("prints the off lines", () => {
		expect(formatFederationState(snapshot({ state: "off" }), { pairCommand: PAIR })).toEqual([
			"Federation is off.",
			`Run ${PAIR} to connect another machine.`,
		]);
	});

	it("prints the on-but-unpaired lines", () => {
		expect(
			formatFederationState(snapshot({ state: "unpaired", running: true, local }), { pairCommand: PAIR }),
		).toEqual(["Federation on as macro. No machines paired.", `Run ${PAIR} to connect another machine.`]);
	});

	it("prints one row per paired machine with its sessions and messaging state", () => {
		const lines = formatFederationState(
			snapshot({ state: "paired", running: true, local, machines: [machine({ sessions: 1 })] }),
			{ pairCommand: PAIR },
		);
		expect(lines).toEqual(["Federation on as macro", "  studio  online  1 session open  messages allowed here"]);
	});

	it("names the machine to open omp on when it is reachable but has no session", () => {
		const lines = formatFederationState(
			snapshot({ state: "paired", running: true, local, machines: [machine({ sessions: 0 })] }),
			{ pairCommand: PAIR },
		);
		expect(lines).toEqual([
			"Federation on as macro",
			"  studio  online  no sessions open  messages allowed here",
			"Open omp on studio to message it.",
		]);
	});

	it("gives no open-omp hint for a machine that is offline or has messages off", () => {
		const lines = formatFederationState(
			snapshot({
				state: "paired",
				running: true,
				local,
				machines: [machine({ online: false, messaging: false, sessions: 0 })],
			}),
			{ pairCommand: PAIR },
		);
		expect(lines).toEqual(["Federation on as macro", "  studio  offline  no sessions open  messages off here"]);
	});

	it("aligns the columns of several machines and pluralizes sessions", () => {
		const lines = formatFederationState(
			snapshot({
				state: "paired",
				running: true,
				local,
				machines: [
					machine({ displayName: "studio", sessions: 3 }),
					machine({
						machineUuid: "uuid-laptop-0000002",
						alias: "laptop",
						displayName: "laptop-long-name",
						online: false,
						messaging: false,
						sessions: 0,
					}),
				],
			}),
			{ pairCommand: PAIR },
		);
		expect(lines[0]).toBe("Federation on as macro");
		expect(lines).toHaveLength(3);
		const [first, second] = lines.slice(1);
		expect(first.startsWith("  studio")).toBe(true);
		expect(second.startsWith("  laptop-long-name")).toBe(true);
		// Same column edges on both rows.
		expect(first.indexOf("online")).toBe(second.indexOf("offline"));
		expect(first.indexOf("3 sessions open")).toBe(second.indexOf("no sessions open"));
		expect(first.endsWith("messages allowed here")).toBe(true);
		expect(second.endsWith("messages off here")).toBe(true);
		expect(Math.max(...lines.map(line => Bun.stringWidth(line)))).toBeLessThanOrEqual(80);
	});
});
