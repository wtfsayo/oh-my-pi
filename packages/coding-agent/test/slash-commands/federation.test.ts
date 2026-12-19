import { afterEach, beforeAll, describe, expect, it, vi } from "bun:test";
import { resetSettingsForTest, Settings } from "@oh-my-pi/pi-coding-agent/config/settings";
import * as daemonClientModule from "@oh-my-pi/pi-coding-agent/daemon/client";
import type { DaemonClient } from "@oh-my-pi/pi-coding-agent/daemon/protocol";
import type {
	FederationPairStatus,
	FederationStatusSnapshot,
} from "@oh-my-pi/pi-coding-agent/daemon/modules/federation";
import * as mesh from "@oh-my-pi/pi-coding-agent/irc/mesh";
import type { MeshRemoteMachine } from "@oh-my-pi/pi-coding-agent/irc/mesh-protocol";
import { BUILTIN_COLLABORATION_SLASH_COMMANDS } from "@oh-my-pi/pi-coding-agent/slash-commands/builtin-collaboration";
import type { SlashCommandSpec, TuiSlashCommandRuntime } from "@oh-my-pi/pi-coding-agent/slash-commands/types";
import { initTheme } from "../../src/ui/theme/service";
import { acpSlash, tuiSlash } from "../helpers/codingagen-29";

beforeAll(async () => {
	resetSettingsForTest();
	await Settings.init({ inMemory: true });
	initTheme();
});

afterEach(() => {
	vi.restoreAllMocks();
});

const PEER = {
	displayName: "studio",
	machineUuid: "uuid-studio-0000001",
	alias: "studio",
	endpoint: "10.0.0.2:44270",
};

const CODE_VIEW: Omit<FederationPairStatus, "revision"> = {
	phase: "code",
	peer: PEER,
	pairingId: "p1",
	code: "482913",
	expiresAt: 2,
};

const OFF_SNAPSHOT: FederationStatusSnapshot = {
	state: "off",
	running: false,
	stateDir: "/tmp/federation-test",
	config: { enabled: false },
	peers: [],
	machines: [],
	pendingCount: 0,
};

/** Resolves undefined when `signal` aborts, the way a real selector settles when its signal fires. */
function holdUntilAbort(signal: AbortSignal): Promise<undefined> {
	if (signal.aborted) return Promise.resolve(undefined);
	return new Promise(resolve => signal.addEventListener("abort", () => resolve(undefined), { once: true }));
}

/** The federation daemon module, scripted over the client's `call`. */
class FakeFederationDaemon {
	pairStatus: FederationPairStatus = { phase: "searching", revision: 1 };
	snapshot: FederationStatusSnapshot = OFF_SNAPSHOT;
	readonly calls: Array<{ method: string; params: Record<string, unknown> | undefined }> = [];
	readonly #waiters = new Set<() => void>();

	setPairView(view: Omit<FederationPairStatus, "revision">): void {
		this.pairStatus = { ...view, revision: this.pairStatus.revision + 1 };
		for (const wake of this.#waiters) wake();
	}

	readonly client = {
		call: async (module: string, method: string, params?: Record<string, unknown>): Promise<unknown> => {
			this.calls.push({ method, params });
			if (method === "status" || method === "start" || method === "stop") return this.snapshot;
			switch (method) {
				case "pair":
					// The search finds one machine and shows the code on the next tick.
					setTimeout(() => this.setPairView(CODE_VIEW), 0);
					return this.pairStatus;
				case "pair_status": {
					const after = typeof params?.afterRevision === "number" ? params.afterRevision : undefined;
					if (after === undefined || this.pairStatus.revision > after) return this.pairStatus;
					await new Promise<void>(resolve => {
						const wake = () => {
							this.#waiters.delete(wake);
							resolve();
						};
						this.#waiters.add(wake);
						setTimeout(wake, 20);
					});
					return this.pairStatus;
				}
				case "pair_answer":
					if (params?.accept === false) this.setPairView({ phase: "failed", reason: "rejected_here" });
					return this.pairStatus;
				case "pair_cancel":
					if (this.pairStatus.phase !== "paired" && this.pairStatus.phase !== "failed") {
						this.setPairView({ phase: "failed", reason: "cancelled" });
					}
					return this.pairStatus;
				default:
					throw new Error(`Unexpected method ${method}`);
			}
		},
	};

	install(): void {
		vi.spyOn(daemonClientModule, "daemonClient").mockResolvedValue(this.client as unknown as DaemonClient);
	}
}

function federationSpec(): SlashCommandSpec {
	const spec = BUILTIN_COLLABORATION_SLASH_COMMANDS.find(command => command.name === "federation");
	if (!spec) throw new Error("federation slash command is not registered");
	return spec;
}

describe("/federation registration", () => {
	it("registers the pairing subcommands with an optional subcommand", () => {
		const spec = federationSpec();
		expect(spec.subcommandOptional).toBe(true);
		expect(spec.subcommands?.map(sub => [sub.name, sub.description])).toEqual([
			["pair", "Pair with another machine"],
			["status", "Show paired machines"],
			["start", "Turn federation on"],
			["stop", "Turn federation off"],
			["remove", "Unpair a machine"],
		]);
	});

	it("describes the paired machines from the mesh roster, or falls back to the static description", () => {
		const spec = federationSpec();
		const describe = () => spec.getTuiAutocompleteDescription?.({} as TuiSlashCommandRuntime);
		const machine = (displayName: string): MeshRemoteMachine => ({
			machineUuid: `uuid-${displayName}`,
			alias: displayName,
			displayName,
			endpoint: "10.0.0.2:44270",
			online: true,
			acl: { presence: true, message: true, revive: false },
			sessions: [],
		});

		vi.spyOn(mesh, "agentMesh").mockReturnValue(undefined);
		expect(describe()).toBeUndefined();
		vi.spyOn(mesh, "agentMesh").mockReturnValue({ remoteMachines: () => [] } as unknown as ReturnType<
			typeof mesh.agentMesh
		>);
		expect(describe()).toBeUndefined();
		vi.spyOn(mesh, "agentMesh").mockReturnValue({
			remoteMachines: () => [machine("studio")],
		} as unknown as ReturnType<typeof mesh.agentMesh>);
		expect(describe()).toBe("Federation: paired with studio");
		vi.spyOn(mesh, "agentMesh").mockReturnValue({
			remoteMachines: () => [machine("studio"), machine("laptop")],
		} as unknown as ReturnType<typeof mesh.agentMesh>);
		expect(describe()).toBe("Federation: paired with 2 machines");
	});
});

describe("/federation status", () => {
	it("prints the status lines in a text host", async () => {
		const daemon = new FakeFederationDaemon();
		daemon.install();
		const h = acpSlash({});

		await h.run("/federation");

		expect(h.printed()).toBe("Federation is off.\nRun omp federation pair to connect another machine.");
		expect(daemon.calls.map(call => call.method)).toEqual(["status"]);
	});

	it("prints the status lines in the TUI", async () => {
		const daemon = new FakeFederationDaemon();
		daemon.install();
		const h = tuiSlash({});

		expect(await h.run("/federation")).toBe(true);

		expect(h.showStatus).toHaveBeenCalledWith(
			"Federation is off.\nRun /federation pair to connect another machine.",
			{ dim: false },
		);
	});
});

describe("/federation pair outside the TUI", () => {
	it("returns a usage message in a text host", async () => {
		const h = acpSlash({});

		await h.run("/federation pair");

		expect(h.printed()).toContain("needs the interactive TUI");
		expect(h.printed()).toContain("omp federation pair");
	});

	it("returns a usage message for remove in a text host", async () => {
		const h = acpSlash({});

		await h.run("/federation remove studio");

		expect(h.printed()).toContain("needs the interactive TUI");
	});
});

describe("/federation pair in the TUI", () => {
	it("asks through the selector with the cursor on Cancel for the code and no timeout", async () => {
		const daemon = new FakeFederationDaemon();
		daemon.install();
		const selectorCalls: Array<{
			title: string;
			options: unknown;
			dialogOptions: Record<string, unknown> | undefined;
			extra: unknown;
		}> = [];
		const h = tuiSlash({
			showHookSelector: (
				title: string,
				options: unknown,
				dialogOptions?: { signal?: AbortSignal; initialIndex?: number },
				extra?: unknown,
			) => {
				selectorCalls.push({
					title,
					options,
					dialogOptions: dialogOptions as Record<string, unknown> | undefined,
					extra,
				});
				// The operator reads the code, sees it does not match, and picks Cancel.
				if (title.startsWith("Pair with studio?")) return Promise.resolve("Cancel");
				return holdUntilAbort(dialogOptions?.signal ?? new AbortController().signal);
			},
		});

		expect(await h.run("/federation pair")).toBe(true);

		// The searching progress holds the composer with its only option.
		expect(selectorCalls[0].title).toBe(
			"Looking for another machine in pairing mode.\nRun omp federation pair on the other machine.",
		);
		expect(selectorCalls[0].options).toEqual(["Cancel pairing"]);
		expect(selectorCalls[0].dialogOptions).not.toHaveProperty("timeout");
		// The code check: same text as the terminal, cursor on the cancelling answer, no timeout.
		expect(selectorCalls[1].title).toBe("Pair with studio?\nCode 482 913\nPair only if studio shows the same code.");
		expect(selectorCalls[1].options).toEqual(["Codes match, pair", "Cancel"]);
		expect(selectorCalls[1].dialogOptions?.initialIndex).toBe(1);
		expect(selectorCalls[1].dialogOptions).not.toHaveProperty("timeout");
		expect(selectorCalls[1].extra).toEqual({ kind: "user" });
		// Refusing the code ends the session with the approved line.
		expect(daemon.calls.filter(call => call.method === "pair_answer").map(call => call.params)).toEqual([
			{ pairingId: "p1", accept: false },
		]);
		expect(h.showWarning).toHaveBeenCalledWith("Pairing cancelled. Nothing was saved.");
		expect(h.showStatus).not.toHaveBeenCalled();
	});
});
