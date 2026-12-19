/**
 * `federation` module: owns the single daemon-scoped {@link FederationService}
 * and {@link DiscoveryManager}, bridging paired remote machines into the local
 * `agents` mesh room (`daemon/modules/agents.ts`).
 *
 * Opt-in by default: nothing binds network ports until `call("start", ...)` is
 * invoked (or persisted `config.json` has `enabled: true`).
 */
import * as os from "node:os";
import * as path from "node:path";
import { errorMessage, isRecord, logger } from "@oh-my-pi/pi-utils";
import {
	DEFAULT_FEDERATION_PORT,
	detectLocalTailscaleIp,
	DiscoveryManager,
	MdnsDiscoveryProvider,
	RelayDiscoveryProvider,
	TailscaleDiscoveryProvider,
	type DiscoveredPeer,
	type DiscoveryProvider,
} from "../../irc/federation/discovery";
import { loadOrCreateIdentity } from "../../irc/federation/identity";
import { ensurePrivateDirectory, readJsonFile, writeJsonAtomic } from "../../irc/federation/persistence";
import {
	formatEndpoint,
	isWildcardHost,
	machineAliasSlug,
	PAIR_ERROR,
	PairingError,
	parseEndpoint,
	type PresenceAgent,
} from "../../irc/federation/protocol";
import { FederationRelayClient } from "../../irc/federation/relay";
import {
	FederationService,
	type AgentReadResult,
	type AgentReviveResult,
	type FederationRoster,
	type IncomingAgentMessage,
	type IncomingAgentRead,
	type IncomingAgentRevive,
	type PendingPairing,
} from "../../irc/federation/service";
import type { PairAccess, PeerAcl } from "../../irc/federation/store";
import type { IrcDeliveryReceipt } from "../../irc/irc-types";
import type {
	MeshPeer,
	MeshRemoteMachine,
	MeshRemoteReadResult,
	MeshRemoteReviveResult,
	MeshRemoteSession,
} from "../../irc/mesh-protocol";
import { MAIN_AGENT_ID } from "../../registry/agent-registry";
import type { DaemonModule, ModuleClient, ModuleContext, ModuleOpen, ModuleUnit } from "../module";
import type { UnitPolicy, UnitSnapshot } from "../protocol";
import {
	defaultAgentsBridge,
	type AgentsFederationBridge,
	type AgentsRoomBridge,
	type RemoteReadParams,
	type RemoteReviveParams,
	type RemoteSendParams,
} from "./agents";

export const FEDERATION_MODULE_KIND = "federation";
export const FEDERATION_MODULE_VERSION = 1;

const CONFIG_FILE = "config.json";
const PRESENCE_PUSH_DEBOUNCE_MS = 250;
const PAIR_SEARCH_INTERVAL_MS = 2_000;
const PAIR_MAX_INITIAL_DELAY_MS = 1_500;
const PAIR_DISCOVER_TIMEOUT_MS = 1_500;
const PAIR_STATUS_MAX_WAIT_MS = 25_000;
const NO_ACCESS: PairAccess = { message: false, revive: false };
const POLICY: UnitPolicy = { hold: "persist", idleMs: 0, onIdle: "stop", restart: "no", survive: "none" };

export interface FederationDaemonConfig {
	enabled: boolean;
	displayName?: string;
	bindEndpoint?: string;
	advertiseHost?: string;
	stateDir?: string;
	identityFile?: string;
	mdns?: boolean;
	tailscale?: boolean;
	relayEndpoint?: string;
	stunServers?: string[];
	disableHolePunch?: boolean;
}

export interface FederationStartParams {
	displayName?: string;
	bindEndpoint?: string;
	advertiseHost?: string;
	stateDir?: string;
	identityFile?: string;
	mdns?: boolean;
	tailscale?: boolean;
	relayEndpoint?: string;
	stunServers?: string[];
	disableHolePunch?: boolean;
	persist?: boolean;
}

/** One paired machine as a front end summarizes it. */
export interface FederationMachineSummary {
	machineUuid: string;
	alias: string;
	displayName: string;
	online: boolean;
	/** This machine lets that one message its agents. */
	messaging: boolean;
	/** This machine lets that one wake its parked agents. */
	revive: boolean;
	/** Live sessions that machine advertises; 0 while offline. */
	sessions: number;
}

export interface FederationStatusSnapshot {
	/** `off`: not running; `starting`: reading the identity; `unpaired`: running with no paired machine; `paired`: at least one. */
	state: "off" | "starting" | "unpaired" | "paired";
	running: boolean;
	stateDir: string;
	config: FederationDaemonConfig;
	relayConnected?: boolean;
	local?: FederationRoster["local"];
	peers: FederationRoster["peers"];
	machines: FederationMachineSummary[];
	pendingCount: number;
}

export type FederationPairPhase = "searching" | "choose" | "code" | "waiting" | "paired" | "failed";

export interface FederationPairCandidate {
	/** host:port or relay:<machineUuid> */
	endpoint: string;
	displayName: string;
	machineUuid?: string;
	/** mdns | tailscale | relay | manual */
	source: string;
}

export interface FederationPairStatus {
	phase: FederationPairPhase;
	/** Increases whenever any other field changes. */
	revision: number;
	/** When the window or the pending record expires. */
	expiresAt?: number;
	/** phase "choose": unpaired machines to pick from. */
	candidates?: FederationPairCandidate[];
	/** phase "searching": a machine that was reached but is not in pairing mode. */
	found?: { displayName: string };
	/** phases code, waiting, paired. */
	peer?: { displayName: string; machineUuid: string; alias: string; endpoint: string };
	pairingId?: string;
	/** Six digits; phases code and waiting. */
	code?: string;
	/** What this machine granted; phases waiting and paired. */
	access?: { message: boolean; revive: boolean };
	/** phase "failed". */
	reason?: "rejected_here" | "rejected_there" | "expired" | "cancelled" | "error";
	/** One operator-readable line; phase "failed". */
	error?: string;
	/** One operator-readable next step, e.g. "Run `omp federation pair` on studio." */
	hint?: string;
}

type FederationPairView = Omit<FederationPairStatus, "revision">;

/** The daemon's one pairing attempt, driven by `pair*` calls and a background search. */
interface PairSession {
	view: FederationPairView;
	/** What `pair` was given: an endpoint, a discovered name or UUID, or `relay:<uuid>`. */
	target?: string;
	/** The endpoint to request pairing from, once known. */
	endpoint?: string;
	/** How hints name the machine at `endpoint`. */
	endpointName?: string;
	windowExpiresAt: number;
	/** No outbound request before this, so two machines started together rarely both initiate. */
	notBefore: number;
	access?: PairAccess;
	timer?: NodeJS.Timeout;
	ticking: boolean;
}

function isTerminalPairPhase(phase: FederationPairPhase): boolean {
	return phase === "paired" || phase === "failed";
}

/** A target `requestPair` dials as given: host:port or relay:<machineUuid>. */
function isDirectPairTarget(target: string): boolean {
	if (/^relay:[A-Za-z0-9_-]{16,64}$/.test(target)) return true;
	try {
		parseEndpoint(target);
		return true;
	} catch {
		return false;
	}
}

function parsePairAccess(value: unknown): PairAccess {
	if (value === undefined) return NO_ACCESS;
	if (!isRecord(value) || typeof value.message !== "boolean" || typeof value.revive !== "boolean") {
		throw new Error("access must be { message: boolean, revive: boolean }");
	}
	return { message: value.message, revive: value.revive };
}

function detectLocalLanIpv4(): string | undefined {
	const interfaces = os.networkInterfaces();
	for (const entries of Object.values(interfaces)) {
		if (!entries) continue;
		for (const entry of entries) {
			if (entry.family === "IPv4" && !entry.internal && !isWildcardHost(entry.address)) {
				return entry.address;
			}
		}
	}
	return undefined;
}

function parsePidQualified(value: string): { pid?: number; agentId: string } {
	const match = /^(\d+)(?:\/([A-Za-z0-9_.-]+))?$/.exec(value);
	if (!match) return { agentId: value };
	return { pid: Number(match[1]), agentId: match[2] ?? MAIN_AGENT_ID };
}

function localPeersToPresenceAgents(peers: readonly MeshPeer[]): PresenceAgent[] {
	const agents: PresenceAgent[] = [];
	for (const peer of peers) {
		agents.push({
			instanceId: String(peer.pid),
			agentId: MAIN_AGENT_ID,
			displayName: peer.title?.slice(0, 128) || `omp-${peer.pid}`,
			status: peer.status,
			capabilities: ["presence", "message"],
			pid: peer.pid,
			...(peer.project ? { project: peer.project.slice(0, 512) } : {}),
			...(peer.cwd ? { cwd: peer.cwd.slice(0, 512) } : {}),
			...(peer.title ? { title: peer.title.slice(0, 256) } : {}),
		});
		for (const sub of peer.agents) {
			agents.push({
				instanceId: `${peer.pid}/${sub.id}`,
				agentId: sub.id,
				displayName: sub.id.slice(0, 128),
				status: sub.status,
				capabilities: ["presence", "message"],
				pid: peer.pid,
				...(peer.project ? { project: peer.project.slice(0, 512) } : {}),
				...(peer.cwd ? { cwd: peer.cwd.slice(0, 512) } : {}),
				...(peer.title ? { title: peer.title.slice(0, 256) } : {}),
			});
		}
	}
	return agents;
}

function rosterToMeshRemoteMachines(roster: FederationRoster): MeshRemoteMachine[] {
	return roster.peers.map(peer => {
		const sessions: MeshRemoteSession[] = peer.agents.map(agent => {
			const parsedPid = agent.pid ?? parsePidQualified(agent.instanceId).pid;
			return {
				instanceId: agent.instanceId,
				agentId: agent.agentId,
				displayName: agent.displayName,
				status: agent.status,
				...(parsedPid !== undefined ? { pid: parsedPid } : {}),
				...(agent.project !== undefined ? { project: agent.project } : {}),
				...(agent.cwd !== undefined ? { cwd: agent.cwd } : {}),
				...(agent.title !== undefined ? { title: agent.title } : {}),
			};
		});
		return {
			machineUuid: peer.machineUuid,
			alias: peer.alias,
			displayName: peer.displayName,
			endpoint: peer.endpoint,
			online: peer.online,
			acl: peer.acl,
			sessions,
		};
	});
}

function expectParamsRecord(params: unknown): Record<string, unknown> {
	return isRecord(params) ? params : {};
}

function expectNonEmptyString(value: unknown, field: string): string {
	if (typeof value !== "string" || !value.trim()) throw new Error(`Missing required string field: ${field}`);
	return value.trim();
}

export interface FederationModuleOptions {
	bridge?: AgentsRoomBridge;
	providersFactory?: (config: FederationDaemonConfig) => DiscoveryProvider[];
	/** Pairing session pacing. */
	pairing?: {
		/** Background search interval. Default 2s. */
		searchIntervalMs?: number;
		/** Wait before the first outbound request. Default a random 0 to 1.5s. */
		initialDelayMs?: () => number;
		/** Discovery time per search round. Default 1.5s. */
		discoverTimeoutMs?: number;
	};
}

export class FederationDaemonModule implements DaemonModule {
	readonly kind = FEDERATION_MODULE_KIND;
	readonly version = FEDERATION_MODULE_VERSION;
	readonly #bridge: AgentsRoomBridge;
	readonly #providersFactory?: (config: FederationDaemonConfig) => DiscoveryProvider[];
	readonly #pairSearchIntervalMs: number;
	readonly #pairInitialDelayMs: () => number;
	readonly #pairDiscoverTimeoutMs: number;
	#context: ModuleContext | undefined;
	#config: FederationDaemonConfig = { enabled: false, mdns: true, tailscale: true };
	#service: FederationService | undefined;
	#relayClient: FederationRelayClient | undefined;
	#discovery: DiscoveryManager | undefined;
	#unsubscribeRoster: (() => void) | undefined;
	#unsubscribeLocalRoster: (() => void) | undefined;
	#presencePushTimer: NodeJS.Timeout | undefined;
	#lastDiscovered = new Map<string, DiscoveredPeer>();
	#pairSession: PairSession | undefined;
	/** The start `init` kicked off from a persisted `enabled` config, while it is still under way. */
	#autoStart: Promise<void> | undefined;
	#disposed = false;
	#pairRevision = 0;
	#pairPublished = "";
	#pairWaiters = new Set<() => void>();

	constructor(options: FederationModuleOptions = {}) {
		this.#bridge = options.bridge ?? defaultAgentsBridge;
		this.#providersFactory = options.providersFactory;
		this.#pairSearchIntervalMs = options.pairing?.searchIntervalMs ?? PAIR_SEARCH_INTERVAL_MS;
		this.#pairInitialDelayMs =
			options.pairing?.initialDelayMs ?? (() => Math.floor(Math.random() * (PAIR_MAX_INITIAL_DELAY_MS + 1)));
		this.#pairDiscoverTimeoutMs = options.pairing?.discoverTimeoutMs ?? PAIR_DISCOVER_TIMEOUT_MS;
	}

	policy(): UnitPolicy {
		return POLICY;
	}

	async init(context: ModuleContext): Promise<void> {
		this.#context = context;
		const configPath = path.join(context.stateDir, CONFIG_FILE);
		const stored = await readJsonFile<FederationDaemonConfig>(configPath);
		if (stored && typeof stored.enabled === "boolean") {
			this.#config = {
				mdns: true,
				tailscale: true,
				...stored,
			};
		}
		if (this.#config.enabled) {
			// Not awaited: reading the identity can wait on an OS vault prompt, and the daemon
			// opens its socket only after every module's init returns.
			const starting = this.#startService(this.#config, false)
				.catch(error => logger.warn("Federation auto-start failed", { error: errorMessage(error) }))
				.then(async () => {
					if (this.#autoStart === starting) this.#autoStart = undefined;
					// The daemon was told to stop while the vault held the start up.
					if (this.#disposed) await this.#stopService(false);
				});
			this.#autoStart = starting;
		}
	}

	open(_context: ModuleContext, _request: ModuleOpen): ModuleUnit {
		throw new Error("federation module uses daemon RPC calls (`call`), not unit opens");
	}

	async call(
		context: ModuleContext,
		method: string,
		params: unknown,
		_client: ModuleClient,
		_unit: { snapshot: UnitSnapshot; unit: ModuleUnit } | undefined,
	): Promise<unknown> {
		this.#context ??= context;
		const input = expectParamsRecord(params);
		if (method === "status") return this.#status();
		// Every other call acts on the service, so it waits for a start already under way instead of racing it.
		await this.#autoStart;
		switch (method) {
			case "start": {
				const stunServers = Array.isArray(input.stunServers)
					? input.stunServers.filter((item): item is string => typeof item === "string" && item.trim().length > 0)
					: undefined;
				const startParams: FederationStartParams = {
					...(typeof input.displayName === "string" ? { displayName: input.displayName } : {}),
					...(typeof input.bindEndpoint === "string" ? { bindEndpoint: input.bindEndpoint } : {}),
					...(typeof input.advertiseHost === "string" ? { advertiseHost: input.advertiseHost } : {}),
					...(typeof input.stateDir === "string" ? { stateDir: input.stateDir } : {}),
					...(typeof input.identityFile === "string" ? { identityFile: input.identityFile } : {}),
					...(typeof input.mdns === "boolean" ? { mdns: input.mdns } : {}),
					...(typeof input.tailscale === "boolean" ? { tailscale: input.tailscale } : {}),
					...(typeof input.relayEndpoint === "string" ? { relayEndpoint: input.relayEndpoint } : {}),
					...(stunServers ? { stunServers } : {}),
					...(typeof input.disableHolePunch === "boolean" ? { disableHolePunch: input.disableHolePunch } : {}),
					...(typeof input.persist === "boolean" ? { persist: input.persist } : {}),
				};
				await this.#startService(
					{
						enabled: true,
						displayName: startParams.displayName ?? this.#config.displayName,
						bindEndpoint: startParams.bindEndpoint ?? this.#config.bindEndpoint,
						advertiseHost: startParams.advertiseHost ?? this.#config.advertiseHost,
						stateDir: startParams.stateDir ?? this.#config.stateDir,
						identityFile: startParams.identityFile ?? this.#config.identityFile,
						mdns: startParams.mdns ?? this.#config.mdns ?? true,
						tailscale: startParams.tailscale ?? this.#config.tailscale ?? true,
						relayEndpoint: startParams.relayEndpoint ?? this.#config.relayEndpoint,
						stunServers: startParams.stunServers ?? this.#config.stunServers,
						disableHolePunch: startParams.disableHolePunch ?? this.#config.disableHolePunch,
					},
					startParams.persist !== false,
				);
				return this.#status();
			}
			case "stop": {
				const persist = input.persist !== false;
				await this.#stopService(persist);
				return this.#status();
			}
			case "discover": {
				const timeoutMs = typeof input.timeoutMs === "number" ? input.timeoutMs : undefined;
				const ports = Array.isArray(input.ports)
					? input.ports.filter((p): p is number => typeof p === "number")
					: undefined;
				const includeOfflineServices = input.includeOfflineServices === true;
				const discovery = this.#discovery ?? this.#buildDiscovery(this.#config);
				const peers = await discovery.discover({ timeoutMs, ports, includeOfflineServices });
				this.#rememberDiscovered(peers);
				return { peers };
			}
			case "pair": {
				const target = typeof input.target === "string" && input.target.trim() ? input.target.trim() : undefined;
				return this.#pair(target);
			}
			case "pair_status": {
				const afterRevision = typeof input.afterRevision === "number" ? input.afterRevision : undefined;
				const waitMs = typeof input.waitMs === "number" ? input.waitMs : 0;
				return this.#pairStatusAfter(afterRevision, waitMs);
			}
			case "pair_choose":
				return this.#pairChoose(expectNonEmptyString(input.endpoint, "endpoint"));
			case "pair_answer": {
				const pairingId = expectNonEmptyString(input.pairingId, "pairingId");
				if (typeof input.accept !== "boolean") throw new Error("Missing required boolean field: accept");
				return this.#pairAnswer(pairingId, input.accept, parsePairAccess(input.access));
			}
			case "pair_cancel":
				return this.#pairCancel();
			case "acl": {
				const service = this.#requireService();
				const selector = expectNonEmptyString(input.peer ?? input.machineUuid, "peer");
				const peer = service.resolvePeer(selector);
				if (!peer) throw new Error(`Unknown active peer: ${selector}`);
				const patch: Partial<PeerAcl> = {};
				if (typeof input.presence === "boolean") patch.presence = input.presence;
				if (typeof input.message === "boolean") patch.message = input.message;
				if (typeof input.revive === "boolean") patch.revive = input.revive;
				if (Object.keys(patch).length === 0) {
					throw new Error("Specify at least one ACL field (presence, message, revive)");
				}
				await service.setPeerAcl(peer.machineUuid, patch);
				const updated = service.getRoster().peers.find(item => item.machineUuid === peer.machineUuid);
				return { peer: updated };
			}
			case "remove": {
				const service = this.#requireService();
				const selector = expectNonEmptyString(input.peer ?? input.machineUuid, "peer");
				const peer = service.resolvePeer(selector);
				if (!peer) throw new Error(`Unknown active peer: ${selector}`);
				await service.removePeer(peer.machineUuid);
				return { removed: peer.machineUuid };
			}
			case "roster": {
				const service = this.#requireService();
				return service.getRoster();
			}
			case "announce": {
				const service = this.#requireService();
				const updates = await service.announceEndpoint();
				await service.broadcastPresence();
				return { updates, pairingEndpoint: service.pairingEndpoint };
			}
			case "send": {
				const service = this.#requireService();
				const selector = expectNonEmptyString(input.peer ?? input.machine, "peer");
				const peer = service.resolvePeer(selector);
				if (!peer) throw new Error(`Unknown active peer: ${selector}`);
				const to = typeof input.to === "string" && input.to.trim() ? input.to.trim() : MAIN_AGENT_ID;
				const from = typeof input.from === "string" && input.from.trim() ? input.from.trim() : "operator";
				const body = expectNonEmptyString(input.body, "body");
				return service.sendMessage(peer.machineUuid, to, from, body);
			}
			case "read": {
				const service = this.#requireService();
				const selector = expectNonEmptyString(input.peer ?? input.machine, "peer");
				const peer = service.resolvePeer(selector);
				if (!peer) throw new Error(`Unknown active peer: ${selector}`);
				const target =
					typeof input.target === "string" && input.target.trim() ? input.target.trim() : MAIN_AGENT_ID;
				const segments = Array.isArray(input.segments)
					? input.segments.filter((item): item is string => typeof item === "string" && item.trim().length > 0)
					: undefined;
				return service.readRemoteAgent(peer.machineUuid, target, segments ? { segments } : undefined);
			}
			case "revive": {
				const service = this.#requireService();
				const selector = expectNonEmptyString(input.peer ?? input.machine, "peer");
				const peer = service.resolvePeer(selector);
				if (!peer) throw new Error(`Unknown active peer: ${selector}`);
				const target =
					typeof input.target === "string" && input.target.trim() ? input.target.trim() : MAIN_AGENT_ID;
				const from = typeof input.from === "string" && input.from.trim() ? input.from.trim() : "operator";
				const reason = typeof input.reason === "string" && input.reason.trim() ? input.reason.trim() : undefined;
				return service.reviveRemoteAgent(peer.machineUuid, target, from, reason);
			}
			default:
				throw new Error(`Unknown federation method: ${method}`);
		}
	}

	keepsDaemonAlive(): boolean {
		return this.#service?.started === true || this.#autoStart !== undefined;
	}

	async dispose(): Promise<void> {
		this.#disposed = true;
		await this.#stopService(false);
		for (const wake of this.#pairWaiters) wake();
	}

	#requireService(): FederationService {
		if (!this.#service?.started) {
			throw new Error("Federation is not running on this daemon. Start it with `omp federation start`.");
		}
		return this.#service;
	}

	#rememberDiscovered(peers: readonly DiscoveredPeer[]): void {
		this.#lastDiscovered.clear();
		for (const peer of peers) {
			this.#lastDiscovered.set(peer.pairingEndpoint, peer);
			this.#lastDiscovered.set(peer.displayName.toLowerCase(), peer);
			if (peer.machineUuid) this.#lastDiscovered.set(peer.machineUuid, peer);
		}
	}

	#status(): FederationStatusSnapshot {
		const stateDir = this.#config.stateDir ?? this.#context?.stateDir ?? "";
		if (!this.#service?.started) {
			return {
				state: this.#autoStart ? "starting" : "off",
				running: false,
				stateDir,
				config: { ...this.#config },
				relayConnected: false,
				peers: [],
				machines: [],
				pendingCount: 0,
			};
		}
		const roster = this.#service.getRoster();
		return {
			state: roster.peers.length > 0 ? "paired" : "unpaired",
			running: true,
			stateDir,
			config: { ...this.#config },
			relayConnected: this.#relayClient?.connected ?? false,
			local: roster.local,
			peers: roster.peers,
			machines: roster.peers.map(peer => ({
				machineUuid: peer.machineUuid,
				alias: peer.alias,
				displayName: peer.displayName,
				online: peer.online,
				messaging: peer.acl.message,
				revive: peer.acl.revive,
				sessions: peer.agents.filter(agent => agent.agentId === MAIN_AGENT_ID).length,
			})),
			pendingCount: this.#service.listPending().length,
		};
	}

	// Pairing session: `pair` opens the window and starts a background search;
	// `pair_answer` records the operator's answers; `pair_status` reports progress.

	async #pair(target: string | undefined): Promise<FederationPairStatus> {
		if (!this.#service?.started) await this.#startService({ ...this.#config, enabled: true }, true);
		const live = this.#pairSession;
		if (live && !isTerminalPairPhase(live.view.phase)) return this.#pairStatus();
		const service = this.#requireService();
		const { expiresAt } = service.openPairingWindow();
		const session: PairSession = {
			view: {
				phase: "searching",
				expiresAt,
				hint: target ? `Looking for ${target}.` : "Looking for another machine.",
			},
			target,
			windowExpiresAt: expiresAt,
			notBefore: Date.now() + this.#pairInitialDelayMs(),
			ticking: false,
		};
		if (target && isDirectPairTarget(target)) {
			session.endpoint = target;
			session.endpointName = target;
		}
		this.#pairSession = session;
		this.#publishPair();
		session.timer = setInterval(() => void this.#pairTick(session), this.#pairSearchIntervalMs);
		session.timer.unref();
		void this.#pairTick(session);
		return this.#pairStatus();
	}

	#pairStatus(): FederationPairStatus {
		const view: FederationPairView = this.#pairSession?.view ?? {
			phase: "failed",
			reason: "cancelled",
			error: "No pairing in progress.",
			hint: "Run `omp federation pair`.",
		};
		return { ...view, revision: this.#pairRevision };
	}

	/** Bump the revision and wake waiting `pair_status` calls when the visible status changed. */
	#publishPair(): void {
		const view = this.#pairSession?.view;
		const serialized = JSON.stringify(view ?? null);
		if (serialized === this.#pairPublished) return;
		this.#pairPublished = serialized;
		this.#pairRevision++;
		for (const wake of this.#pairWaiters) wake();
	}

	#setPairView(session: PairSession, view: FederationPairView): void {
		if (this.#pairSession !== session) return;
		session.view = view;
		this.#publishPair();
	}

	async #pairStatusAfter(afterRevision: number | undefined, waitMs: number): Promise<FederationPairStatus> {
		const budget = Math.max(0, Math.min(waitMs, PAIR_STATUS_MAX_WAIT_MS));
		if (afterRevision === undefined || budget === 0 || this.#pairRevision > afterRevision) return this.#pairStatus();
		const changed = Promise.withResolvers<void>();
		const wake = (): void => changed.resolve();
		this.#pairWaiters.add(wake);
		const timer = setTimeout(wake, budget);
		try {
			await changed.promise;
		} finally {
			clearTimeout(timer);
			this.#pairWaiters.delete(wake);
		}
		return this.#pairStatus();
	}

	/** End the session: stop searching and close the pairing window. */
	#endPair(session: PairSession, view: FederationPairView): void {
		if (this.#pairSession !== session) return;
		clearInterval(session.timer);
		session.timer = undefined;
		const service = this.#service?.started ? this.#service : undefined;
		service?.closePairingWindow();
		this.#setPairView(session, view);
		// A session owns every pending record: one left behind would be offered to the next session as if fresh.
		if (service) {
			for (const pending of service.listPending()) void this.#dropPairing(service, pending.pairingId);
		}
	}

	async #pairTick(session: PairSession): Promise<void> {
		if (session.ticking || this.#pairSession !== session || isTerminalPairPhase(session.view.phase)) return;
		session.ticking = true;
		try {
			await this.#advancePair(session);
		} catch (error) {
			this.#endPair(session, { phase: "failed", reason: "error", error: errorMessage(error) });
		} finally {
			session.ticking = false;
		}
	}

	async #advancePair(session: PairSession): Promise<void> {
		const service = this.#service;
		if (!service?.started) {
			this.#endPair(session, {
				phase: "failed",
				reason: "error",
				error: "Federation stopped on this machine.",
				hint: "Run `omp federation pair` again.",
			});
			return;
		}
		if (session.view.pairingId) {
			this.#followPairing(session, service, session.view.pairingId);
			return;
		}
		const [newest] = service.listPending().sort((left, right) => right.createdAt - left.createdAt);
		if (newest) {
			this.#showPending(session, newest);
			return;
		}
		if (Date.now() >= session.windowExpiresAt) {
			this.#endPair(session, {
				phase: "failed",
				reason: "expired",
				error: "No machine answered before the pairing window closed.",
				hint: "Run `omp federation pair` on both machines again.",
			});
			return;
		}
		if (!session.endpoint && !(await this.#pickEndpoint(session, service))) return;
		if (Date.now() < session.notBefore || !session.endpoint) return;
		// An inbound request may have landed during discovery; answering it beats starting a second pairing.
		if (service.listPending().length > 0) return;
		const name = session.endpointName ?? session.endpoint;
		try {
			const pending = await service.requestPair(session.endpoint);
			if (this.#pairSession !== session || isTerminalPairPhase(session.view.phase)) {
				// The session ended while the handshake ran; the pairing it produced must not outlive it.
				await this.#dropPairing(service, pending.pairingId);
				return;
			}
			this.#showPending(session, pending);
		} catch (error) {
			if (this.#pairSession !== session || isTerminalPairPhase(session.view.phase)) return;
			if (error instanceof PairingError && error.code === PAIR_ERROR.closed) {
				this.#setPairView(session, {
					phase: "searching",
					expiresAt: session.windowExpiresAt,
					found: { displayName: name },
					hint: `Run \`omp federation pair\` on ${name}.`,
				});
				return;
			}
			if (error instanceof PairingError) {
				this.#endPair(session, { phase: "failed", reason: "error", error: errorMessage(error) });
				return;
			}
			this.#setPairView(session, {
				phase: "searching",
				expiresAt: session.windowExpiresAt,
				hint: `Could not reach ${name} (${errorMessage(error)}); still trying.`,
			});
		}
	}

	/** Settle which machine to request; false while still searching or waiting for a choice. */
	async #pickEndpoint(session: PairSession, service: FederationService): Promise<boolean> {
		const candidates = await this.#pairCandidates(service);
		if (this.#pairSession !== session || isTerminalPairPhase(session.view.phase)) return false;
		if (session.target) {
			const lower = session.target.toLowerCase();
			const match = candidates.find(
				candidate =>
					candidate.endpoint === session.target ||
					candidate.machineUuid === session.target ||
					candidate.displayName.toLowerCase() === lower,
			);
			if (!match) {
				this.#setPairView(session, {
					phase: "searching",
					expiresAt: session.windowExpiresAt,
					hint: `Looking for ${session.target}. Run \`omp federation pair\` on it.`,
				});
				return false;
			}
			session.endpoint = match.endpoint;
			session.endpointName = match.displayName;
			return true;
		}
		if (candidates.length === 1) {
			session.endpoint = candidates[0].endpoint;
			session.endpointName = candidates[0].displayName;
			return true;
		}
		if (candidates.length > 1) {
			this.#setPairView(session, {
				phase: "choose",
				expiresAt: session.windowExpiresAt,
				candidates,
				hint: "Pick the machine to pair with.",
			});
			return false;
		}
		this.#setPairView(session, {
			phase: "searching",
			expiresAt: session.windowExpiresAt,
			hint: "Run `omp federation pair` on the other machine.",
		});
		return false;
	}

	async #pairCandidates(service: FederationService): Promise<FederationPairCandidate[]> {
		const discovery = this.#discovery;
		if (!discovery) return [];
		const peers = await discovery.discover({ timeoutMs: this.#pairDiscoverTimeoutMs });
		this.#rememberDiscovered(peers);
		const self = service.identity.machineUuid;
		return peers
			.filter(peer => !peer.paired && peer.machineUuid !== self && peer.pairingEndpoint !== service.pairingEndpoint)
			.map(peer => ({
				endpoint: peer.source === "relay" && peer.machineUuid ? `relay:${peer.machineUuid}` : peer.pairingEndpoint,
				displayName: peer.displayName,
				...(peer.machineUuid ? { machineUuid: peer.machineUuid } : {}),
				source: peer.source,
			}));
	}

	#showPending(session: PairSession, pending: PendingPairing): void {
		const waiting = pending.accepted;
		this.#setPairView(session, {
			phase: waiting ? "waiting" : "code",
			expiresAt: pending.expiresAt,
			peer: {
				displayName: pending.peer.displayName,
				machineUuid: pending.peer.machineUuid,
				alias: machineAliasSlug(pending.peer.displayName, pending.peer.machineUuid),
				endpoint: pending.peer.listenEndpoint,
			},
			pairingId: pending.pairingId,
			code: pending.code,
			...(waiting ? { access: session.access ?? NO_ACCESS } : {}),
			hint: waiting
				? `Waiting for ${pending.peer.displayName} to answer.`
				: `Check that ${pending.peer.displayName} shows the same code, then answer.`,
		});
	}

	#followPairing(session: PairSession, service: FederationService, pairingId: string): void {
		const outcome = service.pairingOutcome(pairingId);
		const peerName = session.view.peer?.displayName ?? "The other machine";
		switch (outcome.state) {
			case "pending": {
				const pending = service.listPending().find(item => item.pairingId === pairingId);
				if (pending) this.#showPending(session, pending);
				return;
			}
			case "active": {
				const peer = service.getRoster().peers.find(item => item.machineUuid === outcome.machineUuid);
				this.#endPair(session, {
					phase: "paired",
					...(peer
						? {
								peer: {
									displayName: peer.displayName,
									machineUuid: peer.machineUuid,
									alias: peer.alias,
									endpoint: peer.endpoint,
								},
								access: { message: peer.acl.message, revive: peer.acl.revive },
							}
						: {}),
				});
				return;
			}
			case "rejected":
				this.#endPair(
					session,
					outcome.by === "local"
						? { phase: "failed", reason: "rejected_here", error: `You declined the pairing with ${peerName}.` }
						: { phase: "failed", reason: "rejected_there", error: `${peerName} declined the pairing.` },
				);
				return;
			case "expired":
				this.#endPair(session, {
					phase: "failed",
					reason: "expired",
					error: "The pairing timed out before both machines answered.",
					hint: "Run `omp federation pair` on both machines again.",
				});
				return;
			case "superseded": {
				// Both machines initiated at once; follow the pairing both of them kept.
				session.access = undefined;
				const kept = service.listPending().find(item => item.pairingId === outcome.by);
				if (kept) {
					this.#showPending(session, kept);
					return;
				}
				this.#setPairView(session, {
					phase: "searching",
					expiresAt: session.windowExpiresAt,
					hint: `Waiting for ${peerName}.`,
				});
				return;
			}
			case "failed":
				this.#endPair(session, { phase: "failed", reason: "error", error: outcome.error });
				return;
		}
	}

	#pairChoose(endpoint: string): FederationPairStatus {
		const session = this.#pairSession;
		if (!session || session.view.phase !== "choose") throw new Error("No machine choice is pending.");
		const candidate = session.view.candidates?.find(item => item.endpoint === endpoint);
		if (!candidate) throw new Error(`Unknown candidate ${JSON.stringify(endpoint)}.`);
		session.endpoint = candidate.endpoint;
		session.endpointName = candidate.displayName;
		this.#setPairView(session, {
			phase: "searching",
			expiresAt: session.windowExpiresAt,
			hint: `Contacting ${candidate.displayName}.`,
		});
		void this.#pairTick(session);
		return this.#pairStatus();
	}

	async #pairAnswer(pairingId: string, accept: boolean, access: PairAccess): Promise<FederationPairStatus> {
		const session = this.#pairSession;
		if (!session || isTerminalPairPhase(session.view.phase)) {
			throw new Error("No pairing in progress. Run `omp federation pair`.");
		}
		if (session.view.pairingId !== pairingId) throw new Error("That pairing is no longer the one being shown.");
		const service = this.#requireService();
		if (!accept) {
			const peerName = session.view.peer?.displayName ?? "the other machine";
			try {
				await service.rejectPair(pairingId);
			} catch {
				// The pairing was settled before this no landed (activated, cancelled there, expired): report that.
				this.#followPairing(session, service, pairingId);
				return this.#pairStatus();
			}
			this.#endPair(session, {
				phase: "failed",
				reason: "rejected_here",
				error: `You declined the pairing with ${peerName}.`,
			});
			return this.#pairStatus();
		}
		await service.acceptPair(pairingId, access);
		session.access = access;
		this.#followPairing(session, service, pairingId);
		return this.#pairStatus();
	}

	async #pairCancel(): Promise<FederationPairStatus> {
		const session = this.#pairSession;
		const service = this.#service?.started ? this.#service : undefined;
		service?.closePairingWindow();
		if (!session || isTerminalPairPhase(session.view.phase)) return this.#pairStatus();
		const pairingId = session.view.pairingId;
		if (pairingId && service) await this.#dropPairing(service, pairingId);
		this.#endPair(session, { phase: "failed", reason: "cancelled", error: "Pairing cancelled." });
		return this.#pairStatus();
	}

	/** Reject a pairing and tell the peer; a pairing already settled is left as it is. */
	async #dropPairing(service: FederationService, pairingId: string): Promise<void> {
		try {
			await service.rejectPair(pairingId);
		} catch (error) {
			logger.debug("Federation pairing was already settled when dropped", { error: errorMessage(error) });
		}
	}

	#buildDiscovery(config: FederationDaemonConfig, service?: FederationService): DiscoveryManager {
		const providers: DiscoveryProvider[] = this.#providersFactory
			? this.#providersFactory(config)
			: [
					...(config.mdns !== false ? [new MdnsDiscoveryProvider({ logger })] : []),
					...(config.tailscale !== false ? [new TailscaleDiscoveryProvider({ logger })] : []),
					...(this.#relayClient ? [new RelayDiscoveryProvider(this.#relayClient)] : []),
				];
		const lookup = service
			? {
					listKnownPeers: () =>
						service.getRoster().peers.map(peer => ({ machineUuid: peer.machineUuid, endpoint: peer.endpoint })),
					refreshPeerEndpoint: (machineUuid: string, candidateEndpoint: string) =>
						service.probeAndRefreshPeerEndpoint(machineUuid, candidateEndpoint),
				}
			: undefined;
		return new DiscoveryManager(providers, lookup);
	}

	async #startService(config: FederationDaemonConfig, persist: boolean): Promise<void> {
		if (this.#service?.started) {
			await this.#stopService(false);
		}
		const stateDir = config.stateDir ?? this.#context?.stateDir;
		if (!stateDir) throw new Error("Federation stateDir is unavailable");
		await ensurePrivateDirectory(stateDir);

		const displayName = config.displayName?.trim() || os.hostname();
		const bindEndpoint = config.bindEndpoint?.trim() || `0.0.0.0:${DEFAULT_FEDERATION_PORT}`;
		const parsedBind = parseEndpoint(bindEndpoint, { allowZero: true });
		let advertiseHost = config.advertiseHost?.trim();
		if (!advertiseHost) {
			if (!isWildcardHost(parsedBind.host)) {
				advertiseHost = parsedBind.host;
			} else {
				advertiseHost = (await detectLocalTailscaleIp()) ?? detectLocalLanIpv4() ?? "127.0.0.1";
			}
		}
		if (isWildcardHost(advertiseHost)) {
			throw new Error("Wildcard bind address requires a non-wildcard advertiseHost");
		}
		const advertiseEndpoint = formatEndpoint({
			host: advertiseHost,
			port: parsedBind.port === 0 ? DEFAULT_FEDERATION_PORT : parsedBind.port,
		});
		const identity = await loadOrCreateIdentity({
			stateDir,
			displayName,
			listenEndpoint: advertiseEndpoint,
			...(config.identityFile ? { identityFile: config.identityFile } : {}),
		});

		let relayClient: FederationRelayClient | undefined;
		if (config.relayEndpoint?.trim()) {
			relayClient = new FederationRelayClient({
				relayEndpoint: config.relayEndpoint.trim(),
				identity,
				...(config.stunServers?.length ? { stunServers: config.stunServers } : {}),
				...(config.disableHolePunch ? { disableHolePunch: true } : {}),
			});
			try {
				await relayClient.start();
			} catch (error) {
				logger.warn("Federation relay connection failed; continuing with direct transport", {
					relay: config.relayEndpoint,
					error: errorMessage(error),
				});
			}
		}

		const service = await FederationService.create({
			stateDir,
			identity,
			bindEndpoint,
			advertiseHost,
			...(relayClient ? { relayClient } : {}),
			logger,
			agents: () => localPeersToPresenceAgents(this.#bridge.listLocalPeers()),
			messageHandler: incoming => this.#handleIncomingMessage(incoming),
			readHandler: incoming => this.#handleIncomingRead(incoming),
			reviveHandler: incoming => this.#handleIncomingRevive(incoming),
		});
		await service.start();

		this.#relayClient = relayClient;
		this.#service = service;
		this.#config = {
			...config,
			enabled: true,
			displayName,
			bindEndpoint,
			advertiseHost,
			stateDir,
		};
		if (persist && this.#context) {
			await writeJsonAtomic(path.join(this.#context.stateDir, CONFIG_FILE), this.#config);
		}

		const discovery = this.#buildDiscovery(this.#config, service);
		await discovery.start({
			machineUuid: service.identity.machineUuid,
			displayName: service.identity.displayName,
			pairingEndpoint: service.pairingEndpoint,
		});
		this.#discovery = discovery;

		this.#unsubscribeRoster = service.onRosterChange(() => {
			this.#bridge.notifyRemoteRosterChanged();
		});
		this.#unsubscribeLocalRoster = this.#bridge.onLocalRosterChanged(() => {
			this.#schedulePresencePush();
		});

		const bridgeAdapter: AgentsFederationBridge = {
			remoteMachines: () => (this.#service?.started ? rosterToMeshRemoteMachines(this.#service.getRoster()) : []),
			sendRemote: params => this.#sendRemote(params),
			readRemote: params => this.#readRemote(params),
			reviveRemote: params => this.#reviveRemote(params),
			noteUserInput: () => this.#service?.noteUserInput(),
		};
		this.#bridge.setFederation(bridgeAdapter);

		// Best-effort startup endpoint update + presence broadcast to already-paired peers.
		if (service.getRoster().peers.length > 0) {
			void service
				.announceEndpoint()
				.catch(() => {})
				.finally(() => {
					void service.broadcastPresence().catch(() => {});
				});
		}
	}

	async #stopService(persist: boolean): Promise<void> {
		const session = this.#pairSession;
		if (session && !isTerminalPairPhase(session.view.phase)) {
			this.#endPair(session, {
				phase: "failed",
				reason: "error",
				error: "Federation stopped on this machine.",
				hint: "Run `omp federation pair` again.",
			});
		}
		if (this.#presencePushTimer) clearTimeout(this.#presencePushTimer);
		this.#presencePushTimer = undefined;
		this.#unsubscribeRoster?.();
		this.#unsubscribeRoster = undefined;
		this.#unsubscribeLocalRoster?.();
		this.#unsubscribeLocalRoster = undefined;
		this.#bridge.setFederation(undefined);
		await this.#discovery?.stop();
		this.#discovery = undefined;
		await this.#service?.stop();
		this.#service = undefined;
		await this.#relayClient?.stop();
		this.#relayClient = undefined;
		this.#config = { ...this.#config, enabled: false };
		if (persist && this.#context) {
			await ensurePrivateDirectory(this.#context.stateDir);
			await writeJsonAtomic(path.join(this.#context.stateDir, CONFIG_FILE), this.#config);
		}
	}

	#schedulePresencePush(): void {
		if (!this.#service?.started || this.#presencePushTimer) return;
		this.#presencePushTimer = setTimeout(() => {
			this.#presencePushTimer = undefined;
			void this.#service?.broadcastPresence().catch(() => {});
		}, PRESENCE_PUSH_DEBOUNCE_MS);
		this.#presencePushTimer.unref();
	}

	async #sendRemote(params: RemoteSendParams): Promise<IrcDeliveryReceipt> {
		const service = this.#service;
		if (!service?.started) {
			return {
				to: params.to,
				outcome: "failed",
				error: "Federation is not running on this daemon.",
			};
		}
		const peer = service.resolvePeer(params.machine);
		if (!peer) {
			return {
				to: params.to,
				outcome: "failed",
				error: `Unknown paired machine "${params.machine}". Check paired peers with \`omp federation roster\`.`,
			};
		}
		const wireFrom = params.from === MAIN_AGENT_ID ? String(params.originPid) : `${params.originPid}/${params.from}`;
		const wireTo =
			params.toPid !== undefined
				? params.to === MAIN_AGENT_ID
					? String(params.toPid)
					: `${params.toPid}/${params.to}`
				: params.to;
		try {
			const receipt = await service.sendMessage(peer.machineUuid, wireTo, wireFrom, params.body);
			return {
				to: params.to,
				outcome: receipt.outcome,
				...(receipt.error ? { error: receipt.error } : {}),
			};
		} catch (error) {
			return {
				to: params.to,
				outcome: "failed",
				error: errorMessage(error),
			};
		}
	}

	async #readRemote(params: RemoteReadParams): Promise<MeshRemoteReadResult> {
		const service = this.#service;
		if (!service?.started) {
			return { ok: false, error: "Federation is not running on this daemon." };
		}
		const peer = service.resolvePeer(params.machine);
		if (!peer) {
			return {
				ok: false,
				error: `Unknown paired machine "${params.machine}". Check paired peers with \`omp federation roster\`.`,
			};
		}
		const wireTarget =
			params.toPid !== undefined
				? params.target === MAIN_AGENT_ID
					? String(params.toPid)
					: `${params.toPid}/${params.target}`
				: params.target;
		try {
			const result = await service.readRemoteAgent(
				peer.machineUuid,
				wireTarget,
				params.segments?.length ? { segments: params.segments } : undefined,
			);
			return {
				ok: true,
				content: result.content,
				contentType: result.contentType,
				...(result.notes ? { notes: result.notes } : {}),
			};
		} catch (error) {
			return { ok: false, error: errorMessage(error) };
		}
	}

	async #reviveRemote(params: RemoteReviveParams): Promise<MeshRemoteReviveResult> {
		const service = this.#service;
		if (!service?.started) {
			return { outcome: "failed", error: "Federation is not running on this daemon." };
		}
		const peer = service.resolvePeer(params.machine);
		if (!peer) {
			return {
				outcome: "failed",
				error: `Unknown paired machine "${params.machine}". Check paired peers with \`omp federation roster\`.`,
			};
		}
		const wireFrom = params.from === MAIN_AGENT_ID ? String(params.originPid) : `${params.originPid}/${params.from}`;
		const wireTarget =
			params.toPid !== undefined
				? params.target === MAIN_AGENT_ID
					? String(params.toPid)
					: `${params.toPid}/${params.target}`
				: params.target;
		try {
			const receipt = await service.reviveRemoteAgent(peer.machineUuid, wireTarget, wireFrom, params.reason);
			return {
				outcome: receipt.outcome,
				...(receipt.status ? { status: receipt.status } : {}),
				...(receipt.error ? { error: receipt.error } : {}),
			};
		} catch (error) {
			return { outcome: "failed", error: errorMessage(error) };
		}
	}

	async #handleIncomingMessage(
		incoming: IncomingAgentMessage,
	): Promise<{ outcome: "injected" | "woken" | "revived" | "failed"; error?: string }> {
		const service = this.#service;
		const rosterPeer = service?.getRoster().peers.find(peer => peer.machineUuid === incoming.senderMachineUuid);
		const fromMachine = rosterPeer?.alias ?? incoming.senderMachineUuid;
		const parsedFrom = parsePidQualified(incoming.from);
		const parsedTo = parsePidQualified(incoming.to);
		const receipt = await this.#bridge.deliverFromFederation({
			fromMachine,
			fromPid: parsedFrom.pid,
			from: parsedFrom.agentId,
			toPid: parsedTo.pid,
			to: parsedTo.agentId,
			body: incoming.body,
			allowRevive: incoming.allowRevive,
		});
		return {
			outcome: receipt.outcome,
			...(receipt.error ? { error: receipt.error } : {}),
		};
	}

	async #handleIncomingRead(incoming: IncomingAgentRead): Promise<AgentReadResult> {
		const parsedTarget = parsePidQualified(incoming.target);
		const result = await this.#bridge.readFromFederation({
			toPid: parsedTarget.pid,
			target: parsedTarget.agentId,
			segments: incoming.segments,
		});
		if (!result.ok) {
			throw new Error(result.error);
		}
		return {
			content: result.content,
			contentType: result.contentType,
			...(result.notes ? { notes: result.notes } : {}),
		};
	}

	async #handleIncomingRevive(incoming: IncomingAgentRevive): Promise<AgentReviveResult> {
		const parsedTarget = parsePidQualified(incoming.target);
		return this.#bridge.reviveFromFederation({
			toPid: parsedTarget.pid,
			target: parsedTarget.agentId,
			from: incoming.from,
			reason: incoming.reason,
		});
	}
}

export function createFederationModule(options: FederationModuleOptions = {}): FederationDaemonModule {
	return new FederationDaemonModule(options);
}

/** Daemon-scoped federation module, wired into the global `agents` room bridge. */
export const federationModule: DaemonModule = createFederationModule({ bridge: defaultAgentsBridge });
