/**
 * The pairing session both front ends run: `omp federation pair` asks through readline,
 * `/federation pair` through the composer's selector. The flow, its abort rules and every
 * line an operator reads live here so the two front ends cannot drift apart.
 */
import type {
	FederationMachineSummary,
	FederationPairCandidate,
	FederationPairStatus,
	FederationStatusSnapshot,
} from "../daemon/modules/federation";

export interface PairFlowUi {
	/** Show a progress state (searching, waiting) until `signal` aborts. Resolves "cancel" when the operator cancels. */
	progress(text: string, hint: string | undefined, signal: AbortSignal): Promise<"cancel" | undefined>;
	/** Pick one machine; undefined cancels. */
	chooseMachine(
		candidates: readonly FederationPairCandidate[],
		signal: AbortSignal,
	): Promise<FederationPairCandidate | undefined>;
	/** Code check. The preselected answer MUST be the cancelling one. */
	confirmCode(peer: string, code: string, signal: AbortSignal): Promise<boolean | undefined>;
	/** Access question; `preselected` is the answer under the cursor. undefined cancels. */
	askAccess(
		kind: "message" | "revive",
		peer: string,
		preselected: boolean,
		signal: AbortSignal,
	): Promise<boolean | undefined>;
}

/** One `federation` daemon module call. */
export type FederationCall = <T>(method: string, params?: Record<string, unknown>) => Promise<T>;

export interface PairFlowOptions {
	target?: string;
	/** How this front end starts pairing, for "try again" lines. */
	pairCommand: string;
	/** Aborting cancels the session (Ctrl+C in the terminal). */
	signal?: AbortSignal;
}

export interface PairFlowResult {
	status: FederationPairStatus;
	lines: string[];
}

/** A yes/no question: its lines, then the two answers in option order. */
export interface PairQuestion {
	lines: string[];
	yes: string;
	no: string;
}

/** A pairing question; `prompt` is what the terminal asks before its `[y/N]`. */
export interface PairFlowQuestion extends PairQuestion {
	prompt: string;
}

type PairPeer = NonNullable<FederationPairStatus["peer"]>;

/** Upper bound the daemon holds one `pair_status` call. */
const STATUS_WAIT_MS = 25_000;

export const CANCEL_PAIRING = "Cancel pairing";
export const CHOOSE_MACHINE = "Pair with which machine?";
export const MACHINE_NUMBER = "Machine number:";
export const UNPAIR_WHICH = "Unpair which machine?";
export const PAIR_NEEDS_TERMINAL =
	"Pairing needs a person at a terminal. Run omp federation pair in an interactive shell.";

/** Six digits as two groups of three. */
export function formatPairCode(code: string): string {
	return `${code.slice(0, 3)} ${code.slice(3)}`;
}

/** The progress line and hint for one searching or waiting status. */
export function pairProgress(status: FederationPairStatus, peer: string): { text: string; hint?: string } {
	if (status.phase === "waiting") return { text: `Waiting for ${peer} to answer.` };
	if (status.found) {
		const found = status.found.displayName;
		return { text: `Found ${found}, but it is not in pairing mode.`, hint: `Run omp federation pair on ${found}.` };
	}
	return {
		text: "Looking for another machine in pairing mode.",
		hint: "Run omp federation pair on the other machine.",
	};
}

/** Option description for one candidate in the machine list. */
export function describeCandidate(candidate: FederationPairCandidate): string {
	return `${candidate.source} · ${candidate.endpoint}`;
}

export function codeQuestion(peer: string, code: string): PairFlowQuestion {
	return {
		lines: [`Pair with ${peer}?`, `Code ${formatPairCode(code)}`, `Pair only if ${peer} shows the same code.`],
		yes: "Codes match, pair",
		no: "Cancel",
		prompt: "Codes match?",
	};
}

export function accessQuestion(kind: "message" | "revive", peer: string): PairFlowQuestion {
	if (kind === "message") {
		return {
			lines: [
				`Allow messages with ${peer}?`,
				"Agents on the two machines can message each other once both machines allow it.",
			],
			yes: "Allow messages",
			no: "Don't allow",
			prompt: "Allow messages?",
		};
	}
	return {
		lines: [`Let ${peer} wake parked agents?`, `A message from ${peer} can restart an agent that went idle here.`],
		yes: "Allow waking",
		no: "Don't allow",
		prompt: "Allow waking?",
	};
}

export function unpairQuestion(peer: string): PairQuestion {
	return {
		lines: [`Unpair ${peer}?`, `${peer} will no longer reach agents on this machine.`],
		yes: "Unpair",
		no: "Cancel",
	};
}

export function unpairedLine(peer: string): string {
	return `Unpaired ${peer}.`;
}

export function messagesOffLine(peer: string, alias: string): string {
	return `Messages with ${peer} are off here. Run omp federation acl ${alias} --message.`;
}

export function wakingOffLine(peer: string, alias: string): string {
	return `Waking agents on ${peer} is off here. Run omp federation acl ${alias} --revive.`;
}

const REMOTE_REFUSAL = "federation_rejected: ";

/**
 * One line for a request a paired machine refused; `self` is how that machine names this one.
 * The two access refusals are fixed wire strings the service allowlists, so they can name the
 * command that lifts them; anything else is passed on as the peer worded it.
 */
export function peerRefusalLine(peer: string, self: string, message: string): string {
	if (!message.startsWith(REMOTE_REFUSAL)) return message;
	const reason = message.slice(REMOTE_REFUSAL.length);
	if (reason === "Message ACL is disabled for this peer") {
		return `${peer} has messages with this machine turned off. Allow them on ${peer} with omp federation acl ${self} --message.`;
	}
	if (reason === "Revive ACL is disabled for this peer") {
		return `${peer} does not let this machine wake its agents. Allow it on ${peer} with omp federation acl ${self} --revive.`;
	}
	return `${peer} refused the request: ${reason}`;
}

export function unknownMachineLine(selector: string, statusCommand: string): string {
	return `No paired machine named ${selector}. Run ${statusCommand} to see paired machines.`;
}

/**
 * The paired machine `selector` names: its UUID, alias or display name (any case), or a unique
 * UUID prefix of at least 8 characters, the prefix the daemon also accepts.
 */
export function findPairedMachine(
	machines: readonly FederationMachineSummary[],
	selector: string,
): FederationMachineSummary | undefined {
	const trimmed = selector.trim();
	if (!trimmed) return undefined;
	const lower = trimmed.toLowerCase();
	const named =
		machines.find(machine => machine.machineUuid === trimmed) ??
		machines.find(machine => machine.alias.toLowerCase() === lower) ??
		machines.find(machine => machine.displayName.toLowerCase() === lower);
	if (named || trimmed.length < 8) return named;
	const byPrefix = machines.filter(machine => machine.machineUuid.startsWith(trimmed));
	return byPrefix.length === 1 ? byPrefix[0] : undefined;
}

function sessionsCell(machine: FederationMachineSummary): string {
	if (machine.sessions === 1) return "1 session open";
	if (machine.sessions > 1) return `${machine.sessions} sessions open`;
	return "no sessions open";
}

/** Status lines shared by `omp federation status` and `/federation`. */
export function formatFederationState(snapshot: FederationStatusSnapshot, options: { pairCommand: string }): string[] {
	const next = `Run ${options.pairCommand} to connect another machine.`;
	if (snapshot.state === "off") return ["Federation is off.", next];
	if (snapshot.state === "starting") {
		return [
			"Federation is starting.",
			"If this stays, look for a system prompt asking to read omp's saved identity (the Keychain on macOS) and allow it.",
		];
	}
	const name = snapshot.local?.displayName ?? "this machine";
	if (snapshot.machines.length === 0) return [`Federation on as ${name}. No machines paired.`, next];
	const rows = snapshot.machines.map(machine => [
		machine.displayName,
		machine.online ? "online" : "offline",
		sessionsCell(machine),
		machine.messaging ? "messages allowed here" : "messages off here",
	]);
	const widths = rows[0].map((_, column) => Math.max(...rows.map(row => Bun.stringWidth(row[column]))));
	const aligned = rows.map(row =>
		row
			.map((cell, column) =>
				column === row.length - 1 ? cell : cell + " ".repeat(widths[column] - Bun.stringWidth(cell)),
			)
			.join("  "),
	);
	// A reachable machine with nobody to receive: the one thing left to do is open a session there.
	const hints = snapshot.machines
		.filter(machine => machine.online && machine.messaging && machine.sessions === 0)
		.map(machine => `Open omp on ${machine.displayName} to message it.`);
	return [`Federation on as ${name}`, ...aligned.map(row => `  ${row}`), ...hints];
}

function isTerminal(status: FederationPairStatus): boolean {
	return status.phase === "paired" || status.phase === "failed";
}

/** What a question is about: a status with another key aborts it. */
function stepKey(status: FederationPairStatus): string {
	switch (status.phase) {
		case "searching":
			return `searching:${status.found?.displayName ?? ""}`;
		case "choose":
			return `choose:${(status.candidates ?? []).map(candidate => candidate.endpoint).join("\n")}`;
		case "code":
		case "waiting":
			return `${status.phase}:${status.pairingId ?? ""}:${status.code ?? ""}`;
		default:
			return status.phase;
	}
}

/**
 * What this machine granted. The service checks the message grant on the sending and the
 * receiving machine, so one machine's yes is not enough and the lines say so.
 */
function accessLines(peer: string, alias: string, access: { message: boolean; revive: boolean }): string[] {
	if (!access.message) {
		return [`Messages with ${peer} are off here. Change it with omp federation acl ${alias} --message.`];
	}
	return [
		access.revive
			? `Messages with ${peer} are allowed here and can wake parked agents.`
			: `Messages with ${peer} are allowed here. Waking parked agents is off.`,
		`They work once ${peer} allows messages too.`,
		`Reach it at agent://@${alias}.`,
	];
}

/** The lines a finished session ends on; `peer` is the last machine the session showed. */
function finalLines(status: FederationPairStatus, peer: PairPeer | undefined, pairCommand: string): string[] {
	const again = `Run ${pairCommand} to try again.`;
	const shown = status.peer ?? peer;
	if (status.phase === "paired") {
		const name = shown?.displayName ?? "the other machine";
		const alias = shown?.alias ?? "";
		return [`Paired with ${name}.`, ...accessLines(name, alias, status.access ?? { message: false, revive: false })];
	}
	switch (status.reason) {
		case "rejected_there":
			return [`${shown?.displayName ?? "The other machine"} cancelled the pairing. Nothing was saved.`];
		case "rejected_here":
		case "cancelled":
			return ["Pairing cancelled. Nothing was saved."];
		case "expired":
			return [
				shown
					? `No answer from ${shown.displayName} before the pairing window closed. Nothing was saved.`
					: "No other machine entered pairing mode. Nothing was saved.",
				again,
			];
		default:
			return status.error ? [status.error, again] : [again];
	}
}

/** The daemon's pairing status, kept current by one long-polling `pair_status` loop. */
class PairStatusWatch {
	#latest: FederationPairStatus;
	#failure: { error: unknown } | undefined;
	readonly #call: FederationCall;
	readonly #stop = new AbortController();
	readonly #listeners = new Set<() => void>();

	constructor(call: FederationCall, initial: FederationPairStatus) {
		this.#call = call;
		this.#latest = initial;
		void this.#poll();
	}

	get latest(): FederationPairStatus {
		if (this.#failure) throw this.#failure.error;
		return this.#latest;
	}

	get failed(): boolean {
		return this.#failure !== undefined;
	}

	/** The last status reached a terminal phase; never throws the poll's failure. */
	get settled(): boolean {
		return isTerminal(this.#latest);
	}

	/** Take a status a call returned; replies that crossed a newer one are dropped. */
	accept(status: FederationPairStatus): void {
		if (status.revision <= this.#latest.revision) return;
		this.#latest = status;
		this.#notify();
	}

	onChange(listener: () => void): () => void {
		this.#listeners.add(listener);
		return () => this.#listeners.delete(listener);
	}

	stop(): void {
		this.#stop.abort();
		this.#listeners.clear();
	}

	async #poll(): Promise<void> {
		const signal = this.#stop.signal;
		while (!signal.aborted && !isTerminal(this.#latest)) {
			const after = this.#latest.revision;
			let next: FederationPairStatus;
			try {
				next = await this.#call<FederationPairStatus>("pair_status", {
					afterRevision: after,
					waitMs: STATUS_WAIT_MS,
				});
			} catch (error) {
				if (signal.aborted) return;
				this.#failure = { error };
				this.#notify();
				return;
			}
			if (signal.aborted) return;
			// The daemon's revisions only grow; an older one than we asked after means it restarted.
			if (next.revision < after) {
				this.#latest = next;
				this.#notify();
			} else this.accept(next);
		}
	}

	#notify(): void {
		for (const listener of this.#listeners) listener();
	}
}

/** Drive one pairing session to a terminal phase and return the final lines to print. */
export async function runPairFlow(
	call: FederationCall,
	ui: PairFlowUi,
	options: PairFlowOptions,
): Promise<PairFlowResult> {
	const outer = options.signal;
	const watch = new PairStatusWatch(
		call,
		await call<FederationPairStatus>("pair", options.target ? { target: options.target } : {}),
	);
	let peer: PairPeer | undefined;
	const finish = (status: FederationPairStatus): PairFlowResult => ({
		status,
		lines: finalLines(status, peer, options.pairCommand),
	});
	const cancel = async (): Promise<PairFlowResult> => finish(await call<FederationPairStatus>("pair_cancel"));

	/** Send an answer; when the daemon refuses it because the session moved on, follow the new status instead. */
	const send = async (
		method: string,
		params: Record<string, unknown>,
		stillCurrent: (status: FederationPairStatus) => boolean,
	): Promise<void> => {
		try {
			watch.accept(await call<FederationPairStatus>(method, params));
		} catch (error) {
			const now = await call<FederationPairStatus>("pair_status");
			watch.accept(now);
			if (stillCurrent(now)) throw error;
		}
	};

	const answerCode = async (
		pairingId: string,
		code: string,
		name: string,
		signal: AbortSignal,
	): Promise<"cancel" | undefined> => {
		const current = (now: FederationPairStatus) => now.phase === "code" && now.pairingId === pairingId;
		const matches = await ui.confirmCode(name, code, signal);
		if (signal.aborted) return;
		if (matches !== true) {
			await send("pair_answer", { pairingId, accept: false }, current);
			return;
		}
		const message = await ui.askAccess("message", name, true, signal);
		if (signal.aborted) return;
		if (message === undefined) return "cancel";
		const revive = message ? await ui.askAccess("revive", name, false, signal) : false;
		if (signal.aborted) return;
		if (revive === undefined) return "cancel";
		await send("pair_answer", { pairingId, accept: true, access: { message, revive } }, current);
	};

	const runStep = async (status: FederationPairStatus, signal: AbortSignal): Promise<"cancel" | undefined> => {
		const name = status.peer?.displayName ?? peer?.displayName ?? "the other machine";
		if (status.phase === "code" && status.pairingId && status.code) {
			return answerCode(status.pairingId, status.code, name, signal);
		}
		if (status.phase === "choose") {
			const chosen = await ui.chooseMachine(status.candidates ?? [], signal);
			if (signal.aborted) return;
			if (!chosen) return "cancel";
			await send("pair_choose", { endpoint: chosen.endpoint }, now => now.phase === "choose");
			return;
		}
		const { text, hint } = pairProgress(status, name);
		return (await ui.progress(text, hint, signal)) === "cancel" ? "cancel" : undefined;
	};

	try {
		while (true) {
			const status = watch.latest;
			if (status.peer) peer = status.peer;
			if (isTerminal(status)) return finish(status);
			if (outer?.aborted) return await cancel();
			const key = stepKey(status);
			const moved = new AbortController();
			const unsubscribe = watch.onChange(() => {
				if (watch.failed || stepKey(watch.latest) !== key) moved.abort();
			});
			let outcome: "cancel" | undefined;
			try {
				outcome = await runStep(status, outer ? AbortSignal.any([outer, moved.signal]) : moved.signal);
			} finally {
				unsubscribe();
			}
			if (outer?.aborted || outcome === "cancel") return await cancel();
		}
	} catch (error) {
		// Leave no session open behind a failure; the failure is what the operator needs to read.
		if (!watch.settled) await call("pair_cancel").catch(() => undefined);
		throw error;
	} finally {
		watch.stop();
	}
}
