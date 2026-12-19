/**
 * Instance side of the agent mesh (see `mesh-protocol.ts`): joins the
 * daemon's global room, mirrors its roster, sends messages to agents of other
 * omp instances (any project) and hands theirs to the local {@link IrcBus}.
 *
 * Bound to the interactive or RPC main session's settings by {@link bindAgentMesh};
 * without a daemon (or one lacking the `agents` module) the mesh stays empty
 * and every remote send fails with a clear receipt.
 */
import type { IrcDeliveryReceipt } from "./irc-types";
import { isRecord, logger, toError } from "@oh-my-pi/pi-utils";
import type { AgentSession } from "../session/agent-session";
import { canonicalProjectDir, daemonClient } from "../daemon/client";
import { type DaemonClient, type DaemonTunnel, GLOBAL_SCOPE } from "../daemon/protocol";
import { AgentRegistry, MAIN_AGENT_ID } from "../registry/agent-registry";
import { sessionFileBelongsToRoot } from "../registry/persisted-agents";
import { IrcBus } from "./bus";
import {
	AGENT_MESH_KIND,
	AGENT_MESH_ROOM_KEY,
	AGENT_MESH_VERSION,
	formatPeerAddress,
	lineReader,
	type MeshDown,
	type MeshPeer,
	type MeshRemoteMachine,
	type MeshSubagent,
	type MeshUp,
	type PeerAddress,
} from "./mesh-protocol";
import { WAKE_BUDGET, WAKE_WINDOW_MS, WakeBudget } from "./wake-budget";

export * from "./wake-budget";

const RECEIPT_TIMEOUT_MS = 40_000;
const REJOIN_DELAY_MS = 1_000;

/** The mesh link of this process. */
export class AgentMesh {
	readonly #projectDir: string;
	/** Canonical {@link #projectDir}, resolved on the first join. */
	#project: string | undefined;
	readonly #session: AgentSession;
	readonly #unsubscribeSession: (() => void)[];
	readonly #lifetime = new AbortController();
	#unsubscribeReconnect?: () => void;
	#unsubscribeRegistry?: () => void;
	#client: DaemonClient | undefined;
	#tunnel: DaemonTunnel | undefined;
	#lease: string | undefined;
	#joining: Promise<void> | undefined;
	#peers = new Map<number, MeshPeer>();
	#remoteMachines = new Map<string, MeshRemoteMachine>();
	readonly #pending = new Map<string, { resolve: (receipt: IrcDeliveryReceipt) => void; timer: NodeJS.Timeout }>();
	readonly #wakes = new WakeBudget<string | number>();
	#publishQueued = false;

	constructor(projectDir: string, session: AgentSession) {
		this.#projectDir = projectDir;
		this.#session = session;
		// A rename, a switch to another session or a `/move` changes what peers see of this instance.
		this.#unsubscribeSession = [
			session.sessionManager.onSessionNameChanged(() => this.#schedulePublish()),
			session.sessionManager.onLocationChanged(() => this.#schedulePublish()),
			session.registerSessionChangeCallback(() => this.#schedulePublish()),
		];
		this.#rejoin();
	}

	/** Canonical project directory this instance advertises; undefined until it first joins. */
	get project(): string | undefined {
		return this.#project;
	}

	/** Live instances in this project, or in every project with `allProjects`; this one excluded. */
	peers(options?: { allProjects?: boolean }): MeshPeer[] {
		return [...this.#peers.values()].filter(
			peer => peer.pid !== process.pid && (options?.allProjects || peer.project === this.#project),
		);
	}

	/** A live instance by pid, whatever its project. */
	peer(pid: number): MeshPeer | undefined {
		return pid === process.pid ? undefined : this.#peers.get(pid);
	}

	/** Paired remote machines advertised by the daemon's federation module. */
	remoteMachines(): MeshRemoteMachine[] {
		return [...this.#remoteMachines.values()];
	}

	/** Resolve a paired remote machine by alias (case-insensitive), machineUuid, or unique UUID prefix. */
	remoteMachine(selector: string): MeshRemoteMachine | undefined {
		const trimmed = selector.trim();
		if (!trimmed) return undefined;
		const byUuid = this.#remoteMachines.get(trimmed);
		if (byUuid) return byUuid;
		const lower = trimmed.toLowerCase();
		for (const machine of this.#remoteMachines.values()) {
			if (machine.alias.toLowerCase() === lower) return machine;
		}
		if (trimmed.length >= 8) {
			const matches = [...this.#remoteMachines.values()].filter(machine => machine.machineUuid.startsWith(trimmed));
			if (matches.length === 1) return matches[0];
		}
		return undefined;
	}

	/** True when `address` resolves to a live local or online remote peer. */
	hasPeer(address: PeerAddress): boolean {
		if (address.machine !== undefined) {
			const machine = this.remoteMachine(address.machine);
			if (!machine?.online) return false;
			if (address.pid === undefined) return true;
			return machine.sessions.some(session => session.pid === address.pid);
		}
		return address.pid !== undefined && this.peer(address.pid) !== undefined;
	}

	/**
	 * Display name of a remote agent: its instance's session title in place of
	 * the pid (`<title>/<id>` for a subagent). Undefined while that instance has
	 * no title; messages still address {@link formatPeerAddress}.
	 */
	label(address: PeerAddress): string | undefined {
		if (address.machine !== undefined) {
			const machine = this.remoteMachine(address.machine);
			if (!machine) return undefined;
			const session =
				address.pid !== undefined ? machine.sessions.find(item => item.pid === address.pid) : machine.sessions[0];
			const title = session?.title;
			if (!title) return undefined;
			return address.id ? `${machine.alias}:${title}/${address.id}` : `${machine.alias}:${title}`;
		}
		if (address.pid === undefined) return undefined;
		const title = this.peer(address.pid)?.title;
		if (!title) return undefined;
		return address.id ? `${title}/${address.id}` : title;
	}

	/** Deliver `body` from local agent `from` to a local-machine or federated remote agent. */
	send(to: PeerAddress, from: string, body: string, progress?: boolean): Promise<IrcDeliveryReceipt> {
		const address = formatPeerAddress(to);
		const tunnel = this.#tunnel;
		if (!tunnel)
			return Promise.resolve({ to: address, outcome: "failed", error: "Not connected to the agent mesh." });
		if (to.machine !== undefined) {
			const remoteKey = `remote:${(this.remoteMachine(to.machine)?.alias ?? to.machine).toLowerCase()}`;
			this.#wakes.sent(remoteKey);
			const id = crypto.randomUUID();
			const { promise, resolve } = Promise.withResolvers<IrcDeliveryReceipt>();
			const timer = setTimeout(() => {
				if (this.#pending.delete(id))
					resolve({ to: address, outcome: "failed", error: "Delivery unconfirmed (timed out)." });
			}, RECEIPT_TIMEOUT_MS);
			timer.unref();
			this.#pending.set(id, {
				resolve: receipt => resolve({ ...receipt, to: address }),
				timer,
			});
			this.#emit({
				t: "send_remote",
				id,
				machine: to.machine,
				...(to.pid !== undefined ? { toPid: to.pid } : {}),
				to: to.id ?? MAIN_AGENT_ID,
				from,
				body,
				...(progress ? { progress } : {}),
			});
			return promise;
		}
		if (to.pid === undefined || !this.#peers.has(to.pid)) {
			return Promise.resolve({
				to: address,
				outcome: "failed",
				error: `No live omp instance with pid ${to.pid}.`,
			});
		}
		this.#wakes.sent(to.pid);
		const id = crypto.randomUUID();
		const { promise, resolve } = Promise.withResolvers<IrcDeliveryReceipt>();
		const timer = setTimeout(() => {
			if (this.#pending.delete(id))
				resolve({ to: address, outcome: "failed", error: "Delivery unconfirmed (timed out)." });
		}, RECEIPT_TIMEOUT_MS);
		timer.unref();
		this.#pending.set(id, {
			resolve: receipt => resolve({ ...receipt, to: address }),
			timer,
		});
		this.#emit({
			t: "send",
			id,
			toPid: to.pid,
			to: to.id ?? MAIN_AGENT_ID,
			from,
			body,
			...(progress ? { progress } : {}),
		});
		return promise;
	}

	/** A person submitted input to this instance; see {@link WakeBudget.attended}. */
	noteUserInput(): void {
		this.#wakes.attended();
		this.#emit({ t: "user_input" });
	}

	/** Leave the room and dispose subscriptions and pending deliveries. */
	stop(): void {
		this.#lifetime.abort();
		for (const unsubscribe of this.#unsubscribeSession) unsubscribe();
		this.#unsubscribeReconnect?.();
		this.#unsubscribeRegistry?.();
		this.#tunnel?.close();
		this.#clearConnection();
	}

	#clearConnection(): void {
		this.#tunnel = undefined;
		this.#peers.clear();
		this.#remoteMachines.clear();
		const lease = this.#lease;
		this.#lease = undefined;
		if (lease) void this.#client?.release(lease).catch(() => {});
		for (const pending of this.#pending.values()) {
			clearTimeout(pending.timer);
			pending.resolve({ to: "", outcome: "failed", error: "Agent mesh connection closed." });
		}
		this.#pending.clear();
	}

	#rejoin(): void {
		if (this.#lifetime.signal.aborted || this.#joining || this.#tunnel) return;
		this.#joining = this.#connect()
			.catch(error => {
				logger.debug("agent mesh unavailable", { error: toError(error).message });
			})
			.finally(() => {
				this.#joining = undefined;
			});
	}

	async #connect(): Promise<void> {
		const signal = this.#lifetime.signal;
		this.#project ??= await canonicalProjectDir(this.#projectDir);
		if (signal.aborted) return;
		const client = await daemonClient();
		if (signal.aborted || client.welcome.caps[AGENT_MESH_KIND] !== AGENT_MESH_VERSION) return;
		if (!this.#client) {
			this.#client = client;
			// Leases and tunnels die with the daemon connection.
			this.#unsubscribeReconnect = client.onReconnect(() => {
				this.#tunnel?.close();
				this.#clearConnection();
				this.#rejoin();
			});
			this.#unsubscribeRegistry = AgentRegistry.global().onChange(event => {
				if (event.type !== "metadata_changed" && event.ref.kind !== "advisor") this.#schedulePublish();
			});
		}
		const opened = await client.open({
			kind: AGENT_MESH_KIND,
			scope: GLOBAL_SCOPE,
			key: AGENT_MESH_ROOM_KEY,
			label: "agent mesh",
		});
		this.#lease = opened.lease;
		if (signal.aborted) {
			this.#clearConnection();
			return;
		}
		let tunnel: DaemonTunnel;
		try {
			tunnel = await client.attach(opened.unit.id, undefined, signal);
		} catch (error) {
			this.#clearConnection();
			throw error;
		}
		if (signal.aborted) {
			tunnel.close();
			return;
		}
		this.#tunnel = tunnel;
		tunnel.start(
			lineReader(message => {
				if (this.#tunnel === tunnel && isRecord(message)) this.#onMessage(message as unknown as MeshDown);
			}),
			() => {
				if (this.#tunnel !== tunnel) return;
				this.#clearConnection();
				if (!signal.aborted) setTimeout(() => this.#rejoin(), REJOIN_DELAY_MS).unref();
			},
		);
		this.#publishState();
	}

	/** Publish state once per microtask, however many changes land in it. */
	#schedulePublish(): void {
		if (this.#publishQueued) return;
		this.#publishQueued = true;
		queueMicrotask(() => {
			this.#publishQueued = false;
			this.#publishState();
		});
	}

	#publishState(): void {
		const project = this.#project;
		if (!this.#tunnel || project === undefined) return;
		const registry = AgentRegistry.global();
		const main = registry.get(MAIN_AGENT_ID);
		const sessionManager = this.#session.sessionManager;
		// The live session, not the registry ref: `/resume`, `/new` and `/move` repoint it without re-registering.
		const sessionFile = sessionManager.getSessionFile() ?? null;
		const agents: MeshSubagent[] = [];
		if (sessionFile) {
			for (const ref of registry.list()) {
				if (ref.kind === "sub" && ref.sessionFile && sessionFileBelongsToRoot(ref.sessionFile, sessionFile)) {
					agents.push({ id: ref.id, status: ref.status, sessionFile: ref.sessionFile });
				}
			}
		}
		this.#emit({
			t: "state",
			state: {
				project,
				sessionFile,
				sessionId: sessionManager.getSessionId(),
				cwd: sessionManager.getCwd(),
				status: main?.status ?? "unknown",
				lastActivity: main?.lastActivity,
				agents,
				title: sessionManager.getSessionName(),
			},
		});
	}

	#emit(message: MeshUp): void {
		this.#tunnel?.send(`${JSON.stringify(message)}\n`);
	}

	#onMessage(message: MeshDown): void {
		switch (message.t) {
			case "roster":
				this.#peers = new Map(message.peers.map(peer => [peer.pid, peer]));
				return;
			case "peer":
				this.#peers.set(message.peer.pid, message.peer);
				return;
			case "remote_roster":
				this.#remoteMachines = new Map(message.machines.map(machine => [machine.machineUuid, machine]));
				return;
			case "receipt": {
				const pending = this.#pending.get(message.id);
				if (!pending) return;
				this.#pending.delete(message.id);
				clearTimeout(pending.timer);
				pending.resolve(message.receipt);
				return;
			}
			case "deliver":
				void this.#deliver(message);
				return;
		}
	}

	async #deliver(message: Extract<MeshDown, { t: "deliver" }>): Promise<void> {
		let receipt: IrcDeliveryReceipt;
		const wakeKey: string | number =
			message.fromMachine !== undefined
				? `remote:${message.fromMachine.toLowerCase()}`
				: (message.fromPid ?? "unknown");
		if (!message.progress && !this.#wakes.spend(wakeKey)) {
			receipt = {
				to: message.to,
				outcome: "failed",
				error: `Refused: instance ${process.pid} accepts at most ${WAKE_BUDGET} messages per ${WAKE_WINDOW_MS / 60_000} minutes from one peer until its user types.`,
			};
		} else {
			const sender: PeerAddress = {
				...(message.fromMachine !== undefined ? { machine: message.fromMachine } : {}),
				...(message.fromPid !== undefined ? { pid: message.fromPid } : {}),
				...(message.from === MAIN_AGENT_ID ? {} : { id: message.from }),
			};
			const fromLabel = this.label(sender);
			try {
				receipt = await IrcBus.global().send({
					from: formatPeerAddress(sender),
					...(fromLabel ? { fromLabel } : {}),
					to: message.to,
					body: message.body,
					localOnly: true,
					...(message.progress ? { progress: true } : {}),
				});
			} catch (error) {
				receipt = { to: message.to, outcome: "failed", error: toError(error).message };
			}
		}
		this.#emit({ t: "receipt", id: message.id, receipt });
	}
}
