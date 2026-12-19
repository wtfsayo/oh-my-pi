/**
 * `agents` module: the switchboard of the agent mesh (`irc/mesh-protocol.ts`).
 *
 * One global unit is the room. Every omp instance, whatever its project,
 * attaches one tunnel. The room fans out peer status to its members and
 * forwards `send`s to the recipient instance and its receipt back.
 * It holds no mailbox: an absent recipient fails the send at once.
 */
import { isRecord, logger } from "@oh-my-pi/pi-utils";
import type { IrcDeliveryReceipt } from "../../irc/irc-types";
import {
	AGENT_MESH_KIND,
	AGENT_MESH_VERSION,
	lineReader,
	type MeshDown,
	type MeshPeer,
	type MeshRemoteMachine,
	type MeshRemoteReadResult,
	type MeshRemoteReviveResult,
	type MeshUp,
} from "../../irc/mesh-protocol";
import type { DaemonModule, ModuleTunnel, ModuleUnit } from "../module";
import type { UnitPolicy } from "../protocol";

/** How long a forwarded send waits for the recipient's receipt. */
const RECEIPT_TIMEOUT_MS = 30_000;

const POLICY: UnitPolicy = { hold: "leases", idleMs: 0, onIdle: "stop", restart: "no", survive: "none" };

interface Member {
	tunnel: ModuleTunnel;
	pid: number;
	/** Last advertised state; the member joins the roster with its first. */
	peer?: MeshPeer;
}

/** A send forwarded to `toPid`, awaiting its receipt for either a local peer or an inbound federation call. */
interface Forward {
	originPid?: number;
	originId?: string;
	resolve?: (receipt: IrcDeliveryReceipt) => void;
	toPid: number;
	to: string;
	timer: NodeJS.Timeout;
}

export interface RemoteSendParams {
	originPid: number;
	machine: string;
	toPid?: number;
	to: string;
	from: string;
	body: string;
	progress?: boolean;
}

export interface RemoteReadParams {
	originPid: number;
	machine: string;
	toPid?: number;
	target: string;
	segments?: string[];
}

export interface RemoteReviveParams {
	originPid: number;
	machine: string;
	toPid?: number;
	target: string;
	from: string;
	reason?: string;
}

export interface InboundFederationDelivery {
	fromMachine: string;
	fromPid?: number;
	from: string;
	toPid?: number;
	to: string;
	body: string;
	allowRevive?: boolean;
}

export interface InboundFederationRead {
	toPid?: number;
	target: string;
	segments?: string[];
}

export interface InboundFederationRevive {
	toPid?: number;
	target: string;
	from: string;
	reason?: string;
}

export interface AgentsFederationBridge {
	remoteMachines(): MeshRemoteMachine[];
	sendRemote(params: RemoteSendParams): Promise<IrcDeliveryReceipt>;
	readRemote(params: RemoteReadParams): Promise<MeshRemoteReadResult>;
	reviveRemote(params: RemoteReviveParams): Promise<MeshRemoteReviveResult>;
	noteUserInput(): void;
}

/**
 * In-process coordinator connecting the daemon's `agents` room unit and `federation` module.
 * Tests instantiate isolated bridges per node; the daemon uses {@link defaultAgentsBridge}.
 */
export class AgentsRoomBridge {
	#room: RoomUnit | undefined;
	#federation: AgentsFederationBridge | undefined;
	#localRosterListeners = new Set<() => void>();

	attachRoom(room: RoomUnit): void {
		this.#room = room;
		room.broadcastRemoteRoster();
	}

	detachRoom(room: RoomUnit): void {
		if (this.#room === room) this.#room = undefined;
	}

	setFederation(federation: AgentsFederationBridge | undefined): void {
		this.#federation = federation;
		this.#room?.broadcastRemoteRoster();
	}

	get federation(): AgentsFederationBridge | undefined {
		return this.#federation;
	}

	listLocalPeers(): MeshPeer[] {
		return this.#room?.listPeers() ?? [];
	}

	onLocalRosterChanged(listener: () => void): () => void {
		this.#localRosterListeners.add(listener);
		return () => {
			this.#localRosterListeners.delete(listener);
		};
	}

	notifyLocalRosterChanged(): void {
		for (const listener of this.#localRosterListeners) {
			try {
				listener();
			} catch (error) {
				logger.debug("agent mesh: local roster listener failed", {
					error: error instanceof Error ? error.message : String(error),
				});
			}
		}
	}

	notifyRemoteRosterChanged(): void {
		this.#room?.broadcastRemoteRoster();
	}

	deliverFromFederation(delivery: InboundFederationDelivery): Promise<IrcDeliveryReceipt> {
		if (!this.#room) {
			return Promise.resolve({
				to: delivery.to,
				outcome: "failed",
				error: "No live omp instances on this machine.",
			});
		}
		return this.#room.deliverFromFederation(delivery);
	}

	readFromFederation(request: InboundFederationRead): Promise<MeshRemoteReadResult> {
		if (!this.#room) {
			return Promise.resolve({
				ok: false,
				error: "No live omp instances on this machine.",
			});
		}
		return this.#room.readFromFederation(request);
	}

	reviveFromFederation(request: InboundFederationRevive): Promise<MeshRemoteReviveResult> {
		if (!this.#room) {
			return Promise.resolve({
				outcome: "failed",
				error: "No live omp instances on this machine.",
			});
		}
		return this.#room.reviveFromFederation(request);
	}
}

function emit(tunnel: ModuleTunnel, message: MeshDown): void {
	tunnel.send(`${JSON.stringify(message)}\n`);
}

export class RoomUnit implements ModuleUnit {
	label = "agent mesh";
	readonly ready = Promise.resolve();
	readonly exited: Promise<{ exitCode?: number; reason?: string }>;
	readonly #exit = Promise.withResolvers<{ exitCode?: number; reason?: string }>();
	readonly #members = new Map<number, Member>();
	readonly #forwards = new Map<string, Forward>();
	readonly #pendingReads = new Map<
		string,
		{ toPid: number; resolve: (result: MeshRemoteReadResult) => void; timer: NodeJS.Timeout }
	>();
	readonly #pendingRevives = new Map<
		string,
		{ toPid: number; resolve: (result: MeshRemoteReviveResult) => void; timer: NodeJS.Timeout }
	>();
	readonly #bridge: AgentsRoomBridge;
	#remoteInFlight = 0;

	constructor(bridge: AgentsRoomBridge = defaultAgentsBridge) {
		this.#bridge = bridge;
		this.exited = this.#exit.promise;
		this.#bridge.attachRoom(this);
	}

	pids(): number[] {
		return [];
	}

	busy(): boolean {
		return (
			this.#forwards.size > 0 ||
			this.#pendingReads.size > 0 ||
			this.#pendingRevives.size > 0 ||
			this.#remoteInFlight > 0
		);
	}

	listPeers(): MeshPeer[] {
		return [...this.#members.values()].flatMap(member => (member.peer ? [member.peer] : []));
	}

	broadcastRemoteRoster(): void {
		const machines = this.#bridge.federation?.remoteMachines() ?? [];
		for (const member of this.#members.values()) emit(member.tunnel, { t: "remote_roster", machines });
	}

	#resolveInboundTarget(toPid: number | undefined): { member: Member } | { error: string } {
		if (toPid !== undefined) {
			const member = this.#members.get(toPid);
			if (!member) return { error: `No live omp instance with pid ${toPid}.` };
			return { member };
		}
		if (this.#members.size === 1) {
			const member = this.#members.values().next().value;
			if (member) return { member };
		}
		if (this.#members.size === 0) {
			return { error: "No live omp instances on this machine." };
		}
		const pids = [...this.#members.keys()].sort((a, b) => a - b).join(", ");
		return {
			error: `Multiple live omp instances on this machine (${pids}); address a specific PID (<pid>@<machine>).`,
		};
	}

	deliverFromFederation(delivery: InboundFederationDelivery): Promise<IrcDeliveryReceipt> {
		const resolved = this.#resolveInboundTarget(delivery.toPid);
		if ("error" in resolved) {
			return Promise.resolve({ to: delivery.to, outcome: "failed", error: resolved.error });
		}
		const target = resolved.member;
		const id = crypto.randomUUID();
		const { promise, resolve } = Promise.withResolvers<IrcDeliveryReceipt>();
		const timer = setTimeout(
			() => this.#settle(id, { to: delivery.to, outcome: "failed", error: "Delivery unconfirmed (timed out)." }),
			RECEIPT_TIMEOUT_MS,
		);
		timer.unref();
		this.#forwards.set(id, {
			resolve,
			toPid: target.pid,
			to: delivery.to,
			timer,
		});
		emit(target.tunnel, {
			t: "deliver",
			id,
			fromMachine: delivery.fromMachine,
			...(delivery.fromPid !== undefined ? { fromPid: delivery.fromPid } : {}),
			from: delivery.from,
			to: delivery.to,
			body: delivery.body,
			...(delivery.allowRevive !== undefined ? { allowRevive: delivery.allowRevive } : {}),
		});
		return promise;
	}

	readFromFederation(request: InboundFederationRead): Promise<MeshRemoteReadResult> {
		const resolved = this.#resolveInboundTarget(request.toPid);
		if ("error" in resolved) {
			return Promise.resolve({ ok: false, error: resolved.error });
		}
		const target = resolved.member;
		const id = crypto.randomUUID();
		const { promise, resolve } = Promise.withResolvers<MeshRemoteReadResult>();
		const timer = setTimeout(() => {
			if (this.#pendingReads.delete(id)) {
				resolve({ ok: false, error: "Remote read timed out waiting for local instance." });
			}
		}, RECEIPT_TIMEOUT_MS);
		timer.unref();
		this.#pendingReads.set(id, { toPid: target.pid, resolve, timer });
		emit(target.tunnel, {
			t: "read_local",
			id,
			target: request.target,
			...(request.segments?.length ? { segments: request.segments } : {}),
		});
		return promise;
	}

	reviveFromFederation(request: InboundFederationRevive): Promise<MeshRemoteReviveResult> {
		const resolved = this.#resolveInboundTarget(request.toPid);
		if ("error" in resolved) {
			return Promise.resolve({ outcome: "failed", error: resolved.error });
		}
		const target = resolved.member;
		const id = crypto.randomUUID();
		const { promise, resolve } = Promise.withResolvers<MeshRemoteReviveResult>();
		const timer = setTimeout(() => {
			if (this.#pendingRevives.delete(id)) {
				resolve({ outcome: "failed", error: "Remote revive timed out waiting for local instance." });
			}
		}, RECEIPT_TIMEOUT_MS);
		timer.unref();
		this.#pendingRevives.set(id, { toPid: target.pid, resolve, timer });
		emit(target.tunnel, {
			t: "revive_local",
			id,
			target: request.target,
			from: request.from,
			...(request.reason ? { reason: request.reason } : {}),
		});
		return promise;
	}

	attach(tunnel: ModuleTunnel): void {
		const pid = tunnel.client.pid;
		const member: Member = { tunnel, pid };
		// A reconnecting instance replaces its stale tunnel.
		this.#members.get(pid)?.tunnel.close();
		this.#members.set(pid, member);
		tunnel.start(
			lineReader(message => {
				if (isRecord(message)) this.#onMessage(member, message as unknown as MeshUp);
			}),
			() => {
				if (this.#members.get(pid) !== member) return;
				this.#members.delete(pid);
				for (const [id, forward] of this.#forwards) {
					if (forward.toPid === pid)
						this.#settle(id, { to: forward.to, outcome: "failed", error: `Instance ${pid} left.` });
					else if (forward.originPid === pid) this.#drop(id);
				}
				for (const [id, pending] of this.#pendingReads) {
					if (pending.toPid === pid) {
						clearTimeout(pending.timer);
						this.#pendingReads.delete(id);
						pending.resolve({ ok: false, error: `Instance ${pid} left.` });
					}
				}
				for (const [id, pending] of this.#pendingRevives) {
					if (pending.toPid === pid) {
						clearTimeout(pending.timer);
						this.#pendingRevives.delete(id);
						pending.resolve({ outcome: "failed", error: `Instance ${pid} left.` });
					}
				}
				this.#broadcastRoster();
				this.#bridge.notifyLocalRosterChanged();
			},
		);
		this.#broadcastRoster();
		emit(tunnel, { t: "remote_roster", machines: this.#bridge.federation?.remoteMachines() ?? [] });
	}

	#onMessage(member: Member, message: MeshUp): void {
		if (this.#members.get(member.pid) !== member) return;
		switch (message.t) {
			case "state":
				member.peer = { ...message.state, pid: member.pid };
				for (const other of this.#members.values()) {
					if (other !== member) emit(other.tunnel, { t: "peer", peer: member.peer });
				}
				this.#bridge.notifyLocalRosterChanged();
				return;
			case "user_input":
				this.#bridge.federation?.noteUserInput();
				return;
			case "send": {
				const target = this.#members.get(message.toPid);
				const to = message.to;
				if (!target) {
					emit(member.tunnel, {
						t: "receipt",
						id: message.id,
						receipt: {
							to,
							outcome: "failed",
							error: `No live omp instance with pid ${message.toPid}.`,
						},
					});
					return;
				}
				const id = crypto.randomUUID();
				const timer = setTimeout(
					() => this.#settle(id, { to, outcome: "failed", error: "Delivery unconfirmed (timed out)." }),
					RECEIPT_TIMEOUT_MS,
				);
				timer.unref();
				this.#forwards.set(id, {
					originPid: member.pid,
					originId: message.id,
					toPid: message.toPid,
					to,
					timer,
				});
				emit(target.tunnel, {
					t: "deliver",
					id,
					fromPid: member.pid,
					from: message.from,
					to,
					body: message.body,
					...(message.progress ? { progress: true } : {}),
				});
				return;
			}
			case "send_remote": {
				const federation = this.#bridge.federation;
				if (!federation) {
					emit(member.tunnel, {
						t: "receipt",
						id: message.id,
						receipt: {
							to: message.to,
							outcome: "failed",
							error: "Federation is not running on this daemon. Start it with `omp federation start`.",
						},
					});
					return;
				}
				this.#remoteInFlight++;
				void federation
					.sendRemote({
						originPid: member.pid,
						machine: message.machine,
						toPid: message.toPid,
						to: message.to,
						from: message.from,
						body: message.body,
						progress: message.progress,
					})
					.then(
						receipt => {
							if (this.#members.get(member.pid) === member) {
								emit(member.tunnel, { t: "receipt", id: message.id, receipt });
							}
						},
						error => {
							if (this.#members.get(member.pid) === member) {
								emit(member.tunnel, {
									t: "receipt",
									id: message.id,
									receipt: {
										to: message.to,
										outcome: "failed",
										error: error instanceof Error ? error.message : String(error),
									},
								});
							}
						},
					)
					.finally(() => {
						this.#remoteInFlight = Math.max(0, this.#remoteInFlight - 1);
					});
				return;
			}
			case "read_remote": {
				const federation = this.#bridge.federation;
				if (!federation) {
					emit(member.tunnel, {
						t: "read_result",
						id: message.id,
						result: {
							ok: false,
							error: "Federation is not running on this daemon. Start it with `omp federation start`.",
						},
					});
					return;
				}
				this.#remoteInFlight++;
				void federation
					.readRemote({
						originPid: member.pid,
						machine: message.machine,
						toPid: message.toPid,
						target: message.target,
						segments: message.segments,
					})
					.then(
						result => {
							if (this.#members.get(member.pid) === member) {
								emit(member.tunnel, { t: "read_result", id: message.id, result });
							}
						},
						error => {
							if (this.#members.get(member.pid) === member) {
								emit(member.tunnel, {
									t: "read_result",
									id: message.id,
									result: { ok: false, error: error instanceof Error ? error.message : String(error) },
								});
							}
						},
					)
					.finally(() => {
						this.#remoteInFlight = Math.max(0, this.#remoteInFlight - 1);
					});
				return;
			}
			case "read_result": {
				const pending = this.#pendingReads.get(message.id);
				if (pending?.toPid === member.pid) {
					clearTimeout(pending.timer);
					this.#pendingReads.delete(message.id);
					pending.resolve(message.result);
				}
				return;
			}
			case "revive_remote": {
				const federation = this.#bridge.federation;
				if (!federation) {
					emit(member.tunnel, {
						t: "revive_result",
						id: message.id,
						result: {
							outcome: "failed",
							error: "Federation is not running on this daemon. Start it with `omp federation start`.",
						},
					});
					return;
				}
				this.#remoteInFlight++;
				void federation
					.reviveRemote({
						originPid: member.pid,
						machine: message.machine,
						toPid: message.toPid,
						target: message.target,
						from: message.from,
						reason: message.reason,
					})
					.then(
						result => {
							if (this.#members.get(member.pid) === member) {
								emit(member.tunnel, { t: "revive_result", id: message.id, result });
							}
						},
						error => {
							if (this.#members.get(member.pid) === member) {
								emit(member.tunnel, {
									t: "revive_result",
									id: message.id,
									result: { outcome: "failed", error: error instanceof Error ? error.message : String(error) },
								});
							}
						},
					)
					.finally(() => {
						this.#remoteInFlight = Math.max(0, this.#remoteInFlight - 1);
					});
				return;
			}
			case "revive_result": {
				const pending = this.#pendingRevives.get(message.id);
				if (pending?.toPid === member.pid) {
					clearTimeout(pending.timer);
					this.#pendingRevives.delete(message.id);
					pending.resolve(message.result);
				}
				return;
			}
			case "receipt": {
				const forward = this.#forwards.get(message.id);
				// Only the recipient may answer its delivery.
				if (forward?.toPid === member.pid) this.#settle(message.id, message.receipt);
				return;
			}
			default:
				logger.debug("agent mesh: unknown message", { pid: member.pid });
		}
	}

	#settle(id: string, receipt: IrcDeliveryReceipt): void {
		const forward = this.#drop(id);
		if (!forward) return;
		if (forward.resolve) {
			forward.resolve(receipt);
			return;
		}
		if (forward.originPid !== undefined && forward.originId !== undefined) {
			const origin = this.#members.get(forward.originPid);
			if (origin) emit(origin.tunnel, { t: "receipt", id: forward.originId, receipt });
		}
	}

	#drop(id: string): Forward | undefined {
		const forward = this.#forwards.get(id);
		if (!forward) return undefined;
		clearTimeout(forward.timer);
		this.#forwards.delete(id);
		return forward;
	}

	#broadcastRoster(): void {
		const peers = this.listPeers();
		for (const member of this.#members.values()) emit(member.tunnel, { t: "roster", peers });
	}

	async stop(reason: string): Promise<void> {
		this.#bridge.detachRoom(this);
		// oxlint-disable-next-line unicorn/no-useless-spread -- snapshot: the loop body may add or remove forwards
		for (const id of [...this.#forwards.keys()]) {
			const forward = this.#drop(id);
			forward?.resolve?.({ to: forward.to, outcome: "failed", error: "Agent mesh stopped." });
		}
		for (const [id, pending] of this.#pendingReads) {
			clearTimeout(pending.timer);
			this.#pendingReads.delete(id);
			pending.resolve({ ok: false, error: "Agent mesh stopped." });
		}
		for (const [id, pending] of this.#pendingRevives) {
			clearTimeout(pending.timer);
			this.#pendingRevives.delete(id);
			pending.resolve({ outcome: "failed", error: "Agent mesh stopped." });
		}
		for (const member of this.#members.values()) member.tunnel.close();
		this.#members.clear();
		this.#exit.resolve({ reason });
	}
}

export const defaultAgentsBridge = new AgentsRoomBridge();

export function createAgentsModule(bridge: AgentsRoomBridge = defaultAgentsBridge): DaemonModule {
	return {
		kind: AGENT_MESH_KIND,
		version: AGENT_MESH_VERSION,
		policy: () => POLICY,
		open: () => new RoomUnit(bridge),
	};
}

/** Agent mesh switchboard, one global room unit (key: `AGENT_MESH_ROOM_KEY`). */
export const agentsModule: DaemonModule = createAgentsModule(defaultAgentsBridge);
