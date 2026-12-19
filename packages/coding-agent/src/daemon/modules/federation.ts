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
import { formatEndpoint, isWildcardHost, parseEndpoint, type PresenceAgent } from "../../irc/federation/protocol";
import { FederationRelayClient } from "../../irc/federation/relay";
import {
	FederationService,
	type AgentReadResult,
	type AgentReviveResult,
	type FederationRoster,
	type IncomingAgentMessage,
	type IncomingAgentRead,
	type IncomingAgentRevive,
} from "../../irc/federation/service";
import type { PeerAcl } from "../../irc/federation/store";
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

export interface FederationStatusSnapshot {
	running: boolean;
	stateDir: string;
	config: FederationDaemonConfig;
	relayConnected?: boolean;
	local?: FederationRoster["local"];
	peers: FederationRoster["peers"];
	pendingCount: number;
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
}

export class FederationDaemonModule implements DaemonModule {
	readonly kind = FEDERATION_MODULE_KIND;
	readonly version = FEDERATION_MODULE_VERSION;
	readonly #bridge: AgentsRoomBridge;
	readonly #providersFactory?: (config: FederationDaemonConfig) => DiscoveryProvider[];
	#context: ModuleContext | undefined;
	#config: FederationDaemonConfig = { enabled: false, mdns: true, tailscale: true };
	#service: FederationService | undefined;
	#relayClient: FederationRelayClient | undefined;
	#discovery: DiscoveryManager | undefined;
	#unsubscribeRoster: (() => void) | undefined;
	#unsubscribeLocalRoster: (() => void) | undefined;
	#presencePushTimer: NodeJS.Timeout | undefined;
	#lastDiscovered = new Map<string, DiscoveredPeer>();

	constructor(options: FederationModuleOptions = {}) {
		this.#bridge = options.bridge ?? defaultAgentsBridge;
		this.#providersFactory = options.providersFactory;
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
			try {
				await this.#startService(this.#config, false);
			} catch (error) {
				logger.warn("Federation auto-start failed", { error: errorMessage(error) });
			}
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
		switch (method) {
			case "status":
				return this.#status();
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
				this.#lastDiscovered.clear();
				for (const peer of peers) {
					this.#lastDiscovered.set(peer.pairingEndpoint, peer);
					this.#lastDiscovered.set(peer.displayName.toLowerCase(), peer);
					if (peer.machineUuid) this.#lastDiscovered.set(peer.machineUuid, peer);
				}
				return { peers };
			}
			case "window": {
				const service = this.#requireService();
				const durationMs = typeof input.durationMs === "number" ? input.durationMs : undefined;
				return service.openPairingWindow(durationMs);
			}
			case "pending": {
				const service = this.#requireService();
				return { pending: service.listPending() };
			}
			case "pair": {
				const service = this.#requireService();
				const target = expectNonEmptyString(input.target ?? input.endpoint, "target");
				const endpoint = this.#resolvePairTarget(target);
				return service.requestPair(endpoint);
			}
			case "approve": {
				const service = this.#requireService();
				const pairingId = expectNonEmptyString(input.pairingId, "pairingId");
				const fingerprint = expectNonEmptyString(input.fingerprint, "fingerprint");
				return service.approve(pairingId, fingerprint);
			}
			case "confirm": {
				const service = this.#requireService();
				const pairingId = expectNonEmptyString(input.pairingId, "pairingId");
				const active = await service.confirmPair(pairingId);
				return {
					machineUuid: active.machineUuid,
					displayName: active.identity.displayName,
					endpoint: active.identity.listenEndpoint,
					acl: active.acl,
				};
			}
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
		return this.#service?.started === true;
	}

	async dispose(): Promise<void> {
		await this.#stopService(false);
	}

	#requireService(): FederationService {
		if (!this.#service?.started) {
			throw new Error("Federation is not running on this daemon. Start it with `omp federation start`.");
		}
		return this.#service;
	}

	#resolvePairTarget(target: string): string {
		if (/^relay:[A-Za-z0-9_-]{16,64}$/.test(target.trim())) {
			return target.trim();
		}
		try {
			parseEndpoint(target);
			return target;
		} catch {
			const cached = this.#lastDiscovered.get(target) ?? this.#lastDiscovered.get(target.toLowerCase());
			if (cached) return cached.pairingEndpoint;
			throw new Error(
				`Invalid pairing endpoint ${JSON.stringify(target)}; pass host:port, relay:<machineUuid>, or run \`omp federation discover\` first.`,
			);
		}
	}

	#status(): FederationStatusSnapshot {
		const stateDir = this.#config.stateDir ?? this.#context?.stateDir ?? "";
		if (!this.#service?.started) {
			return {
				running: false,
				stateDir,
				config: { ...this.#config },
				relayConnected: false,
				peers: [],
				pendingCount: 0,
			};
		}
		const roster = this.#service.getRoster();
		return {
			running: true,
			stateDir,
			config: { ...this.#config },
			relayConnected: this.#relayClient?.connected ?? false,
			local: roster.local,
			peers: roster.peers,
			pendingCount: this.#service.listPending().length,
		};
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
