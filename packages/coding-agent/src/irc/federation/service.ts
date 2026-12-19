import { createHash, X509Certificate } from "node:crypto";
import {
	createServer as createTcpServer,
	connect as connectTcp,
	type AddressInfo,
	type Server,
	type Socket,
} from "node:net";
import type { Duplex } from "node:stream";
import { connect as connectTls, createServer as createTlsServer, type TLSSocket } from "node:tls";
import { WakeBudget } from "../wake-budget";
import { FrameChannel } from "./frames";
import {
	domainHash,
	envelopeFingerprint,
	publicIdentity,
	signEnvelope,
	transportChallenge,
	verifyEnvelope,
	type IdentityMaterial,
} from "./identity";
import {
	assertAdvertisableEndpoint,
	derivedFederationEndpoint,
	DOMAINS,
	ENDPOINT_UPDATE_TTL_MS,
	expectSafeText,
	fingerprintsEqual,
	formatEndpoint,
	FEDERATION_PROTOCOL,
	isWildcardHost,
	machineAliasSlug,
	MAX_MESSAGE_BODY_BYTES,
	MAX_READ_CHUNK_BYTES,
	MAX_REMOTE_READ_BYTES,
	MESSAGE_TTL_MS,
	PAIR_ERROR,
	PAIRING_VERSION_MESSAGE,
	PAIRING_WINDOW_MS,
	pairingCode,
	PairingError,
	pairNonceCommitment,
	parseEndpoint,
	parsePairMessage,
	PRESENCE_HEARTBEAT_MS,
	PRESENCE_TTL_MS,
	randomBase64Url,
	READ_TTL_MS,
	REVIVE_TTL_MS,
	sanitizeSafeText,
	sliceUtf8Chunks,
	type AgentMessage,
	type AgentMessageReceipt,
	type AgentReadChunk,
	type AgentReadRequest,
	type AgentReviveReceipt,
	type AgentReviveRequest,
	type Endpoint,
	type EndpointProbe,
	type EndpointUpdate,
	type EndpointUpdateAck,
	type MessageOutcome,
	type PairCancel,
	type PairCommit,
	type PairConfirm,
	type PairError,
	type PairIdentity,
	type PairMessage,
	type PairResponse,
	type PairReveal,
	type PairRevealAck,
	type PairStart,
	type PairTranscript,
	type PairTransportChallenge,
	type PairTransportProof,
	type Presence,
	type PresenceAgent,
	type ReviveOutcome,
} from "./protocol";
import type { FederationRelayClient, RelayTransportMode, RelayTunnelKind } from "./relay";
import {
	assertNoActiveKeyConflict,
	PeerStore,
	pendingPeerIdentity,
	type ActivePeer,
	type CreatedPending,
	type PairAccess,
	type PendingPeer,
} from "./store";

/** The pairing a transport proof or commit is bound to. */
interface TransportBinding {
	pairingId: string;
	transcriptHash: string;
}

const CONNECT_TIMEOUT_MS = 10_000;
const MESSAGE_RESPONSE_TIMEOUT_MS = 120_000;
const MAX_PAIRING_CONNECTIONS_PER_IP = 16;
const MAX_FEDERATION_CONNECTIONS_PER_IP = 64;
/** Concurrent pre-handshake TLS sockets per IP; each raw socket closes exactly once. */
export const MAX_TLS_HANDSHAKES_PER_IP = 32;
const MAX_PAIRING_STARTS_PER_MINUTE = 30;
const CONFIRM_RETRY_MS = 1_000;
const PENDING_SWEEP_MS = 1_000;
/** Finished pairings `pairingOutcome` still answers for, and responder rejections a confirm is refused against. */
const MAX_REMEMBERED_PAIRINGS = 256;

export interface FederationLogger {
	debug?(message: string, fields?: Record<string, unknown>): void;
	info?(message: string, fields?: Record<string, unknown>): void;
	warn?(message: string, fields?: Record<string, unknown>): void;
	error?(message: string, fields?: Record<string, unknown>): void;
}

export interface IncomingAgentMessage {
	messageId: string;
	senderMachineUuid: string;
	from: string;
	to: string;
	body: string;
	/** Whether the peer holds `acl.revive`; false forbids implicit revival on parked/aborted recipients. */
	allowRevive: boolean;
}

export interface MessageDeliveryResult {
	outcome: MessageOutcome;
	error?: string;
}

export interface IncomingAgentRead {
	requestId: string;
	senderMachineUuid: string;
	target: string;
	segments?: string[];
}

export interface AgentReadResult {
	content: string;
	contentType: string;
	notes?: string[];
}

export interface RemoteReadOptions {
	segments?: string[];
	/** Invoked synchronously as each verified signed chunk arrives over mTLS. */
	onChunk?: (chunk: string, seq: number, done: boolean) => void;
}

export interface IncomingAgentRevive {
	requestId: string;
	senderMachineUuid: string;
	target: string;
	from: string;
	reason?: string;
}

export interface AgentReviveResult {
	outcome: ReviveOutcome;
	status?: string;
	error?: string;
}

export type FederationTransportKind = "direct" | "holepunch" | "relay";

export interface FederationServiceOptions {
	stateDir: string;
	identity: IdentityMaterial;
	agents?: () => PresenceAgent[] | Promise<PresenceAgent[]>;
	/** Local delivery boundary, normally OMP IrcBus. No handler means messages fail closed. */
	messageHandler?: (message: IncomingAgentMessage) => Promise<MessageDeliveryResult>;
	/** Local read boundary for streaming remote transcript/output reads. Fail closed if omitted. */
	readHandler?: (request: IncomingAgentRead) => Promise<AgentReadResult>;
	/** Local revive boundary for parked/aborted agents. Fail closed if omitted. */
	reviveHandler?: (request: IncomingAgentRevive) => Promise<AgentReviveResult>;
	/** Optional WAN rendezvous & zero-knowledge relay client for NAT hole-punching and relay fallback. */
	relayClient?: FederationRelayClient;
	logger?: FederationLogger;
	store?: PeerStore;
	/** Local pairing listener address; defaults to `identity.listenEndpoint`. Federation binds on port + 1. */
	bindEndpoint?: string;
	/** Host peers dial; defaults to the `identity.listenEndpoint` host and must not be a wildcard address. */
	advertiseHost?: string;
	/** Absolute connection deadlines; a peer trickling bytes cannot extend them. */
	timeouts?: {
		/** Connect, TLS handshake, pairing, transport, and presence exchanges. Default 10s. */
		connectMs?: number;
		/** One agent message from first frame to signed receipt, including the local handler. Default 120s. */
		messageResponseMs?: number;
		/** How long a half-closed connection waits for the peer to close. Default 1s. */
		closeGraceMs?: number;
		/** How long a pairing waits for both operators to answer. Default 10 minutes. */
		pendingMs?: number;
		/** How often an accepted initiator re-sends its confirm while the other operator has not answered. Default 1s. */
		confirmRetryMs?: number;
	};
}

/** A pairing waiting for operators, as both machines show it. */
export interface PendingPairing {
	pairingId: string;
	role: "initiator" | "responder";
	/** Six digits both operators compare. */
	code: string;
	peer: { machineUuid: string; displayName: string; listenEndpoint: string };
	createdAt: number;
	expiresAt: number;
	/** The local operator's answer is recorded. */
	accepted: boolean;
}

export type PairingOutcome =
	| { state: "pending" }
	| { state: "active"; machineUuid: string }
	| { state: "rejected"; by: "local" | "remote" }
	| { state: "expired" }
	/** Lost the both-initiated tie-break to pairing `by`. */
	| { state: "superseded"; by: string }
	| { state: "failed"; error: string };

export interface RemoteAgent {
	address: string;
	machineUuid: string;
	instanceId: string;
	agentId: string;
	displayName: string;
	status: string;
	capabilities: PresenceAgent["capabilities"];
	pid?: number;
	project?: string;
	cwd?: string;
	title?: string;
}

export interface FederationRoster {
	local: {
		machineUuid: string;
		alias: string;
		displayName: string;
		pairingEndpoint: string;
		federationEndpoint: string;
		bootstrapEpoch: number;
	};
	peers: Array<{
		machineUuid: string;
		alias: string;
		displayName: string;
		endpoint: string;
		pairedAt: number;
		lastSeenAt?: number;
		online: boolean;
		lastTransport?: FederationTransportKind;
		acl: ActivePeer["acl"];
		agents: RemoteAgent[];
	}>;
}

function messageOf(error: unknown): string {
	return error instanceof Error ? error.message : String(error);
}

/**
 * Protocol rejections safe to echo to a peer that has not authenticated yet.
 * Anything else (parser details, file paths, OpenSSL output) is replaced with
 * generic text so internal errors never leak pre-auth.
 */
const SAFE_PAIR_ERROR_MESSAGES: ReadonlySet<string> = new Set([
	"Pairing window is closed",
	PAIRING_VERSION_MESSAGE,
	"Expected pair_reveal",
	"Pairing reveal does not match its commitment",
	"Responder has not accepted this pairing yet",
	"The other operator rejected this pairing",
	"Pairing was cancelled",
	"Cancel transcript hash mismatch",
	"Invalid pairing cancel signature",
	"Pairing start rate limit exceeded",
	"Cannot pair a machine with itself",
	"Pairing ID has already been used",
	"Pairing already exists",
	"Pairing replay cache is full",
	"Unknown or expired pairing",
	"Unknown responder pairing",
	"Peer machine UUID is already paired with different keys",
	"Peer key material is already paired under another machine UUID",
	"Confirm transcript hash mismatch",
	"Invalid initiator pairing signature",
	"Pairing is not confirmed and accepted",
	"Transport transcript hash mismatch",
	"Expected initiator transport proof",
	"Transport proof binding mismatch",
	"Invalid transport proof signature",
	"Expected initiator commit",
	"Commit binding mismatch",
	"Invalid commit signature",
	"Unknown active peer",
	"Peer does not advertise message capability",
	"Peer does not advertise presence capability",
	"Message ACL is disabled for this peer",
	"Presence ACL is disabled for this peer",
	"Message recipient machine mismatch",
	"Message is expired or has an invalid validity window",
	"Invalid message signature",
	"Message replay detected",
	"Message replay cache is full",
	"Message wake budget exhausted for this peer",
	"Presence is expired or has an invalid validity window",
	"Invalid presence signature",
	"Presence replay detected",
	"Plaintext listener only accepts pair_start, pair_confirm, and pair_cancel",
	"Expected transport challenge, presence, message, read, revive, or endpoint frame",
	"Endpoint update is expired or has an invalid validity window",
	"Invalid endpoint update signature",
	"Stale endpoint update sequence",
	"Read recipient machine mismatch",
	"Read request is expired or has an invalid validity window",
	"Invalid read request signature",
	"Revive ACL is disabled for this peer",
	"Revive capability is not enabled on both peers",
	"Revive recipient machine mismatch",
	"Revive request is expired or has an invalid validity window",
	"Invalid revive request signature",
	"Revive request replay detected",
]);

const GENERIC_PAIR_ERROR_MESSAGES: Record<string, string> = {
	pairing_rejected: "Pairing request rejected",
	federation_rejected: "Federation request rejected",
	unexpected_message: "Unexpected message",
	approval_required: "Responder approval required",
	pairing_closed: "Pairing window is closed",
	pair_rejected: "Pairing was rejected",
	pairing_version: PAIRING_VERSION_MESSAGE,
};

/** A `pair_error` frame; a {@link PairingError} keeps its stable code, anything else gets `fallbackCode`. */
function pairError(fallbackCode: string, error: unknown, pairingId?: string): PairMessage {
	const code = error instanceof PairingError ? error.code : fallbackCode;
	const detail = messageOf(error);
	const message = SAFE_PAIR_ERROR_MESSAGES.has(detail)
		? detail
		: (GENERIC_PAIR_ERROR_MESSAGES[code] ?? "Request rejected");
	return {
		kind: "pair_error",
		...(pairingId ? { pairingId } : {}),
		code,
		message: sanitizeSafeText(message, 512) || "Request rejected",
	};
}

/** The error a `pair_error` reply becomes on the requesting side, keeping the peer's code. */
function remotePairError(reply: PairError): PairingError {
	return new PairingError(reply.code, `${reply.code}: ${reply.message}`);
}

function proofPayload(proof: PairTransportProof): Omit<PairTransportProof, "signature"> {
	const { signature: _signature, ...payload } = proof;
	return payload;
}

function commitPayload(commit: PairCommit): Omit<PairCommit, "signature"> {
	const { signature: _signature, ...payload } = commit;
	return payload;
}

function presencePayload(presence: Presence): Omit<Presence, "signature"> {
	const { signature: _signature, ...payload } = presence;
	return payload;
}

function agentMessagePayload(message: AgentMessage): Omit<AgentMessage, "signature"> {
	const { signature: _signature, ...payload } = message;
	return payload;
}

function agentMessageReceiptPayload(receipt: AgentMessageReceipt): Omit<AgentMessageReceipt, "signature"> {
	const { signature: _signature, ...payload } = receipt;
	return payload;
}

function agentReadRequestPayload(request: AgentReadRequest): Omit<AgentReadRequest, "signature"> {
	const { signature: _signature, ...payload } = request;
	return payload;
}

function agentReadChunkPayload(chunk: AgentReadChunk): Omit<AgentReadChunk, "signature"> {
	const { signature: _signature, ...payload } = chunk;
	return payload;
}

function agentReviveRequestPayload(request: AgentReviveRequest): Omit<AgentReviveRequest, "signature"> {
	const { signature: _signature, ...payload } = request;
	return payload;
}

function agentReviveReceiptPayload(receipt: AgentReviveReceipt): Omit<AgentReviveReceipt, "signature"> {
	const { signature: _signature, ...payload } = receipt;
	return payload;
}

function endpointUpdatePayload(update: EndpointUpdate): Omit<EndpointUpdate, "signature"> {
	const { signature: _signature, ...payload } = update;
	return payload;
}

function endpointUpdateAckPayload(ack: EndpointUpdateAck): Omit<EndpointUpdateAck, "signature"> {
	const { signature: _signature, ...payload } = ack;
	return payload;
}

function certificateHash(certificate: Buffer): string {
	return createHash("sha256").update(certificate).digest("base64url");
}

function certificatePublicKeyHash(certificateDer: Uint8Array): string {
	const certificate = new X509Certificate(Buffer.from(certificateDer));
	const der = certificate.publicKey.export({ type: "spki", format: "der" });
	return createHash("sha256").update(der).digest("base64url");
}

export class FederationService {
	#options: FederationServiceOptions;
	#identity: IdentityMaterial;
	#store: PeerStore;
	#pairingServer: Server | undefined;
	#federationServer: Server | undefined;
	#bindPairingEndpoint: Endpoint;
	#bindFederationEndpoint: Endpoint;
	readonly #advertiseHost: string;
	#pairingEndpoint: Endpoint;
	#federationEndpoint: Endpoint;
	#pairingWindowUntil = 0;
	#presenceTimer: NodeJS.Timeout | undefined;
	#presenceSeqByPeer = new Map<string, number>();
	#sockets = new Set<Socket>();
	#connections = new Map<string, number>();
	#handshakes = new Map<string, number>();
	#deadlines = new WeakMap<Socket, NodeJS.Timeout>();
	#pairingStarts: number[] = [];
	#wakes = new WakeBudget<string>();
	#rosterListeners = new Set<() => void>();
	#relayClient: FederationRelayClient | undefined;
	#lastTransportByPeer = new Map<string, FederationTransportKind>();
	#directFailedUntilByPeer = new Map<string, number>();
	#pendingSweepTimer: NodeJS.Timeout | undefined;
	/** Outcomes of pairings that left the pending store, for {@link pairingOutcome}. */
	#outcomes = new Map<string, PairingOutcome>();
	/** Responder pairings the local operator rejected: pairing ID -> transcript hash. */
	#rejectedHere = new Map<string, string>();
	#confirmLoops = new Set<string>();
	/** Pairings whose removal from the store is under way; see {@link #settle}. */
	#settling = new Set<string>();
	#started = false;

	constructor(options: FederationServiceOptions, store: PeerStore) {
		this.#options = options;
		this.#identity = options.identity;
		this.#store = store;
		this.#bindPairingEndpoint = parseEndpoint(options.bindEndpoint ?? options.identity.listenEndpoint, {
			allowZero: true,
		});
		this.#advertiseHost =
			options.advertiseHost ?? parseEndpoint(options.identity.listenEndpoint, { allowZero: true }).host;
		if (isWildcardHost(this.#advertiseHost)) {
			throw new Error("Wildcard bind address requires a non-wildcard advertiseHost");
		}
		// Peers always derive the federation port as pairing port + 1.
		this.#bindFederationEndpoint =
			this.#bindPairingEndpoint.port === 0
				? { host: this.#bindPairingEndpoint.host, port: 0 }
				: derivedFederationEndpoint(formatEndpoint(this.#bindPairingEndpoint));
		this.#pairingEndpoint = { host: this.#advertiseHost, port: this.#bindPairingEndpoint.port };
		this.#federationEndpoint = { host: this.#advertiseHost, port: this.#bindFederationEndpoint.port };
		this.#relayClient = options.relayClient;
	}

	static async create(options: FederationServiceOptions): Promise<FederationService> {
		const store = options.store ?? (await PeerStore.open(options.stateDir));
		return new FederationService(options, store);
	}

	get pairingEndpoint(): string {
		return formatEndpoint(this.#pairingEndpoint);
	}

	get federationEndpoint(): string {
		return formatEndpoint(this.#federationEndpoint);
	}

	get identity(): PairIdentity {
		return publicIdentity(this.#identity);
	}

	get started(): boolean {
		return this.#started;
	}

	get relayClient(): FederationRelayClient | undefined {
		return this.#relayClient;
	}

	/** Last transport mode used to reach a peer (`direct`, `holepunch`, or `relay`). */
	lastTransportForPeer(machineUuid: string): FederationTransportKind | undefined {
		return this.#lastTransportByPeer.get(machineUuid);
	}

	/** Attach or swap a WAN relay client while running. */
	setRelayClient(client: FederationRelayClient | undefined): void {
		if (this.#relayClient && this.#relayClient !== client) {
			this.#relayClient.setIncomingTunnelHandler(undefined);
		}
		this.#relayClient = client;
		if (client && this.#started) {
			client.setIncomingTunnelHandler((stream, kind, transport) => {
				this.acceptIncomingTunnel(stream, kind, transport);
			});
		}
	}

	/** Accept an inbound WAN hole-punched or relayed Duplex stream into the pairing or pinned-mTLS server. */
	acceptIncomingTunnel(stream: Duplex, kind: RelayTunnelKind, _transport: RelayTransportMode): void {
		if (!this.#started) {
			stream.destroy();
			return;
		}
		if (kind === "pairing") {
			this.#track(stream as unknown as Socket, "pairing", () =>
				this.#handlePairingSocket(stream as unknown as Socket),
			);
			return;
		}
		if (!this.#federationServer) {
			stream.destroy();
			return;
		}
		this.#federationServer.emit("connection", stream);
	}

	/** Subscribe to roster changes (activation, presence, ACL updates, endpoint updates, peer removal). */
	onRosterChange(listener: () => void): () => void {
		this.#rosterListeners.add(listener);
		return () => {
			this.#rosterListeners.delete(listener);
		};
	}

	/** Resolve an active peer by exact machineUuid, alias (case-insensitive), or unique UUID prefix. */
	resolvePeer(selector: string): ActivePeer | undefined {
		return this.#store.resolveActive(selector);
	}

	#emitRosterChange(): void {
		for (const listener of this.#rosterListeners) {
			try {
				listener();
			} catch (error) {
				this.#options.logger?.debug?.("Federation roster listener failed", { error: messageOf(error) });
			}
		}
	}

	async start(): Promise<void> {
		if (this.#started) return;
		const maxAttempts = this.#bindPairingEndpoint.port === 0 ? 8 : 1;
		let pairingServer: Server | undefined;
		let federationServer: Server | undefined;
		for (let attempt = 1; ; attempt++) {
			const nextPairing = createTcpServer(socket =>
				this.#track(socket, "pairing", () => this.#handlePairingSocket(socket)),
			);
			const nextFederation = createTlsServer(
				{
					key: this.#identity.transportPrivateKeyPem,
					cert: this.#identity.transportCertificate,
					requestCert: true,
					rejectUnauthorized: false,
					minVersion: "TLSv1.2",
				},
				socket => this.#track(socket, "federation", () => this.#handleFederationSocket(socket)),
			);
			nextFederation.on("connection", socket => this.#trackHandshake(socket));
			try {
				await this.#listen(nextPairing, this.#bindPairingEndpoint);
				if (this.#bindPairingEndpoint.port === 0) {
					const actualPairing = this.#address(nextPairing);
					if (actualPairing.port >= 65_535) {
						throw Object.assign(new Error("Pairing port must leave room for the federation port"), {
							code: "EADDRINUSE",
						});
					}
					this.#bindFederationEndpoint = { host: actualPairing.host, port: actualPairing.port + 1 };
				}
				await this.#listen(nextFederation, this.#bindFederationEndpoint);
				pairingServer = nextPairing;
				federationServer = nextFederation;
				break;
			} catch (error) {
				await this.#closeServer(nextPairing);
				await this.#closeServer(nextFederation);
				const isRetryable = attempt < maxAttempts && (error as NodeJS.ErrnoException).code === "EADDRINUSE";
				if (!isRetryable) throw error;
			}
		}
		this.#pairingServer = pairingServer;
		this.#federationServer = federationServer;
		this.#pairingEndpoint = { host: this.#advertiseHost, port: this.#address(pairingServer).port };
		this.#federationEndpoint = { host: this.#advertiseHost, port: this.#address(federationServer).port };
		this.#identity = { ...this.#identity, listenEndpoint: formatEndpoint(this.#pairingEndpoint) };
		this.#started = true;
		if (this.#relayClient) {
			this.#relayClient.setIncomingTunnelHandler((stream, kind, transport) => {
				this.acceptIncomingTunnel(stream, kind, transport);
			});
		}
		this.#presenceTimer = setInterval(() => void this.broadcastPresence(), PRESENCE_HEARTBEAT_MS);
		this.#presenceTimer.unref();
		this.#pendingSweepTimer = setInterval(() => void this.#sweepExpiredPending(), PENDING_SWEEP_MS);
		this.#pendingSweepTimer.unref();
		// An initiator restarted after its operator accepted picks the confirm and transport back up.
		for (const pending of this.#store.listPending()) {
			if (pending.role === "initiator" && pending.accepted) this.#startConfirmLoop(pending.pairingId);
		}
		this.#options.logger?.info?.("OMP federation listening", {
			pairingEndpoint: this.pairingEndpoint,
			federationEndpoint: this.federationEndpoint,
		});
	}

	async stop(): Promise<void> {
		this.#started = false;
		this.#relayClient?.setIncomingTunnelHandler(undefined);
		if (this.#presenceTimer) clearInterval(this.#presenceTimer);
		this.#presenceTimer = undefined;
		clearInterval(this.#pendingSweepTimer);
		this.#pendingSweepTimer = undefined;
		for (const socket of this.#sockets) socket.destroy();
		this.#sockets.clear();
		await this.#closeServer(this.#pairingServer);
		await this.#closeServer(this.#federationServer);
		this.#pairingServer = undefined;
		this.#federationServer = undefined;
	}

	openPairingWindow(durationMs = PAIRING_WINDOW_MS): { expiresAt: number } {
		if (!this.#started) throw new Error("Federation service is not started");
		if (!Number.isFinite(durationMs) || durationMs <= 0 || durationMs > PAIRING_WINDOW_MS) {
			throw new Error(`Pairing window must be between 1 and ${PAIRING_WINDOW_MS}ms`);
		}
		this.#pairingWindowUntil = Date.now() + durationMs;
		return { expiresAt: this.#pairingWindowUntil };
	}

	/** Refuse inbound pair requests again; pairings already under way are unaffected. */
	closePairingWindow(): void {
		this.#pairingWindowUntil = 0;
	}

	listPending(): PendingPairing[] {
		return this.#store.listPending().map(pending => this.#pendingPairing(pending));
	}

	/**
	 * Run the four-frame commit-then-reveal handshake and record the pairing for
	 * both operators to compare. Accepts `host:port` (direct TCP) or
	 * `relay:<machineUuid>` (zero-knowledge relay pairing). A `pair_error` reply
	 * rejects with a {@link PairingError} carrying the peer's code.
	 */
	async requestPair(endpointText: string): Promise<PendingPairing> {
		this.#requireStarted();
		const relayMatch = /^relay:([A-Za-z0-9_-]{16,64})$/.exec(endpointText.trim());
		const endpoint = relayMatch ? undefined : parseEndpoint(endpointText);
		const relayTargetUuid = relayMatch?.[1];
		const startedAt = Date.now();
		const pairingId = randomBase64Url(16);
		const initiatorNonce = randomBase64Url(16);
		const initiator = this.identity;
		const start: PairStart = {
			kind: "pair_start",
			pairingId,
			initiatorCommitment: pairNonceCommitment(pairingId, initiatorNonce, initiator),
			initiator,
		};
		const { channel, response: rawResponse } = await this.#openPairingExchange(endpoint, start, relayTargetUuid);
		let transcript: PairTranscript;
		let transcriptHash: string;
		try {
			const response = parsePairMessage(rawResponse);
			if (response.kind === "pair_error") throw remotePairError(response);
			if (response.kind !== "pair_response") throw new Error("Expected pair_response");
			if (response.pairingId !== pairingId) throw new Error("Pairing response does not match the request");
			if (response.responder.machineUuid === initiator.machineUuid) {
				throw new Error("Cannot pair a machine with itself");
			}
			if (relayTargetUuid && response.responder.machineUuid !== relayTargetUuid) {
				throw new Error("Responder is not the relay target machine");
			}
			transcript = {
				protocol: FEDERATION_PROTOCOL,
				kind: "pair-transcript",
				pairingId,
				initiatorNonce,
				responderNonce: response.responderNonce,
				initiator,
				responder: response.responder,
			};
			channel.write({ kind: "pair_reveal", pairingId, initiatorNonce } satisfies PairReveal);
			const ack = parsePairMessage(await channel.read());
			if (ack.kind === "pair_error") throw remotePairError(ack);
			if (ack.kind !== "pair_reveal_ack" || ack.pairingId !== pairingId) throw new Error("Expected pair_reveal_ack");
			transcriptHash = envelopeFingerprint(transcript);
			if (!fingerprintsEqual(transcriptHash, ack.transcriptHash)) {
				throw new Error("Responder transcript hash mismatch");
			}
			if (
				!verifyEnvelope(response.responder.envelopePublicKey, DOMAINS.responder, transcript, ack.responderSignature)
			) {
				throw new Error("Invalid responder pairing signature");
			}
			channel.end();
		} finally {
			channel.destroy();
		}
		// Dated from before the responder recorded it, so the initiator gives up first and never confirms a
		// pairing the responder already let expire.
		const created = await this.#createPending({
			pairingId,
			transcript,
			transcriptHash,
			role: "initiator",
			now: startedAt,
		});
		return this.#pendingPairing(created.pending);
	}

	/**
	 * Record the local operator's yes and the access it grants the peer. On the
	 * initiator this starts the background confirm loop; the responder acks the
	 * initiator's confirm once this answer is recorded.
	 */
	async acceptPair(pairingId: string, access: PairAccess): Promise<void> {
		this.#requireStarted();
		const pending = this.#store.getPending(pairingId);
		if (!pending) throw new Error("Unknown or expired pairing");
		// The operator compared a code derived from this hash; it must still describe the stored transcript.
		if (!fingerprintsEqual(envelopeFingerprint(pending.transcript), pending.transcriptHash)) {
			throw new Error("Stored transcript hash is invalid");
		}
		const accepted = await this.#store.acceptPending(pairingId, access);
		if (accepted.role === "initiator") this.#startConfirmLoop(pairingId);
	}

	/**
	 * Record the local operator's no, drop the pending record, and push a signed
	 * `pair_cancel` to the peer. A responder also refuses the initiator's next
	 * confirm with `pair_rejected`, for when the push does not arrive.
	 */
	async rejectPair(pairingId: string): Promise<void> {
		const pending = this.#store.getPending(pairingId);
		if (!pending) throw new Error("Unknown or expired pairing");
		// Remembered before the record goes: a confirm landing in between must hear "rejected", not "unknown pairing".
		if (pending.role === "responder") this.#remember(this.#rejectedHere, pairingId, pending.transcriptHash);
		// Activation may have won the lock since the read; then this machine is paired and the no comes too late.
		if (!(await this.#settlePending(pairingId, { state: "rejected", by: "local" }))) {
			this.#rejectedHere.delete(pairingId);
			throw new Error("Unknown or expired pairing");
		}
		if (!this.#started) return;
		const unsigned: Omit<PairCancel, "signature"> = {
			kind: "pair_cancel",
			pairingId,
			transcriptHash: pending.transcriptHash,
		};
		const cancel: PairCancel = {
			...unsigned,
			signature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.pairCancel, unsigned),
		};
		const peer = pendingPeerIdentity(pending);
		try {
			await this.#pairingRequest(parseEndpoint(peer.listenEndpoint), cancel, peer.machineUuid);
		} catch (error) {
			// The peer's record expires on its own; the local answer is already final.
			this.#options.logger?.debug?.("Could not deliver pairing cancel", { error: messageOf(error) });
		}
	}

	/** Where a pairing stands; answers for finished pairings too, within a bounded memory. */
	pairingOutcome(pairingId: string): PairingOutcome {
		const recorded = this.#outcomes.get(pairingId);
		if (recorded) return recorded;
		if (this.#settling.has(pairingId) || this.#store.getPending(pairingId)) return { state: "pending" };
		const active = this.#store.listActive().find(peer => peer.pairingId === pairingId);
		if (active) return { state: "active", machineUuid: active.machineUuid };
		if (this.#store.hasExpiredPending(pairingId)) return { state: "expired" };
		return { state: "failed", error: "Unknown pairing" };
	}

	getRoster(): FederationRoster {
		const now = Date.now();
		const aliases = this.#store.activeAliasMap();
		return {
			local: {
				machineUuid: this.#identity.machineUuid,
				alias: machineAliasSlug(this.#identity.displayName, this.#identity.machineUuid),
				displayName: this.#identity.displayName,
				pairingEndpoint: this.pairingEndpoint,
				federationEndpoint: this.federationEndpoint,
				bootstrapEpoch: this.#store.bootstrapEpoch,
			},
			peers: this.#store.listActive().map(peer => {
				const presence = peer.lastPresence;
				const online = Boolean(presence && presence.expiresAt > now && peer.acl.presence);
				return {
					machineUuid: peer.machineUuid,
					alias: aliases.get(peer.machineUuid) ?? machineAliasSlug(peer.identity.displayName, peer.machineUuid),
					displayName: peer.identity.displayName,
					endpoint: peer.identity.listenEndpoint,
					pairedAt: peer.pairedAt,
					lastSeenAt: peer.lastSeenAt,
					online,
					...(this.#lastTransportByPeer.has(peer.machineUuid)
						? { lastTransport: this.#lastTransportByPeer.get(peer.machineUuid) }
						: {}),
					acl: peer.acl,
					agents:
						online && presence ? presence.agents.map(agent => this.#remoteAgent(peer.machineUuid, agent)) : [],
				};
			}),
		};
	}

	listRemoteAgents(): RemoteAgent[] {
		return this.getRoster().peers.flatMap(peer => peer.agents);
	}

	async setPeerAcl(machineUuid: string, acl: Partial<ActivePeer["acl"]>): Promise<void> {
		await this.#store.setAcl(machineUuid, acl);
		this.#emitRosterChange();
	}

	/** Reset wake budgets for peers this user recently messaged, matching the local mesh. */
	noteUserInput(): void {
		this.#wakes.attended();
	}

	async removePeer(machineUuid: string): Promise<void> {
		await this.#store.removeActive(machineUuid);
		this.#presenceSeqByPeer.delete(machineUuid);
		this.#emitRosterChange();
	}

	/**
	 * Broadcast a signed EndpointUpdate carrying this node's current pairingEndpoint to
	 * all active peers so they update their stored endpoint without re-pairing.
	 */
	async announceEndpoint(): Promise<Array<{ machineUuid: string; ok: boolean; error?: string }>> {
		this.#requireStarted();
		const peers = this.#store.listActive();
		if (peers.length === 0) return [];
		const update = await this.#makeEndpointUpdate();
		return Promise.all(
			peers.map(async peer => {
				try {
					await this.#sendEndpointUpdateTo(peer, update);
					return { machineUuid: peer.machineUuid, ok: true };
				} catch (error) {
					return { machineUuid: peer.machineUuid, ok: false, error: messageOf(error) };
				}
			}),
		);
	}

	/**
	 * Probe an untrusted discovery candidate for an already-paired peer: authenticates the
	 * remote node via pinned mTLS, fetches a freshly signed EndpointUpdate, verifies the
	 * Ed25519 signature and strictly monotonic endpointSeq, and updates the stored endpoint.
	 */
	async probeAndRefreshPeerEndpoint(machineUuid: string, candidatePairingEndpoint: string): Promise<boolean> {
		this.#requireStarted();
		const peer = this.#store.getActive(machineUuid);
		if (!peer) return false;
		assertAdvertisableEndpoint(candidatePairingEndpoint);
		if (peer.identity.listenEndpoint === candidatePairingEndpoint) return false;
		const endpoint = derivedFederationEndpoint(candidatePairingEndpoint);
		const { channel } = await this.#connectTls(endpoint, peer.identity);
		try {
			const probe: EndpointProbe = {
				kind: "endpoint_probe",
				requesterMachineUuid: this.#identity.machineUuid,
			};
			channel.write(probe);
			const response = parsePairMessage(await channel.read());
			channel.end();
			if (response.kind !== "endpoint_update") return false;
			if (response.machineUuid !== peer.machineUuid) throw new Error("Endpoint update machine mismatch");
			if (response.listenEndpoint !== candidatePairingEndpoint) {
				throw new Error("Probed endpoint does not match signed advertisement");
			}
			this.#verifyEndpointUpdate(peer, response);
			await this.#store.updateActiveEndpoint(peer.machineUuid, response.listenEndpoint, response.endpointSeq);
			this.#directFailedUntilByPeer.delete(peer.machineUuid);
			this.#emitRosterChange();
			return true;
		} finally {
			channel.destroy();
		}
	}

	/** Send one signed agent message and verify the recipient's signed delivery receipt. */
	async sendMessage(machineUuid: string, to: string, from: string, body: string): Promise<AgentMessageReceipt> {
		this.#requireStarted();
		expectSafeText(from, "message sender", 256);
		expectSafeText(to, "message recipient", 256);
		if (typeof body !== "string" || !body || Buffer.byteLength(body) > MAX_MESSAGE_BODY_BYTES) {
			throw new Error(`Message body must be non-empty and at most ${MAX_MESSAGE_BODY_BYTES} bytes`);
		}
		const peer = this.#store.getActive(machineUuid);
		if (!peer) throw new Error("Unknown active peer");
		if (!peer.identity.capabilities.includes("message"))
			throw new Error("Peer does not advertise message capability");
		if (!peer.acl.message) throw new Error("Message ACL is disabled for this peer");
		const sentAt = Date.now();
		const unsigned: Omit<AgentMessage, "signature"> = {
			kind: "message",
			messageId: randomBase64Url(16),
			senderMachineUuid: this.#identity.machineUuid,
			recipientMachineUuid: peer.machineUuid,
			from,
			to,
			body,
			sentAt,
			expiresAt: sentAt + MESSAGE_TTL_MS,
		};
		const message: AgentMessage = {
			...unsigned,
			signature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.message, unsigned),
		};
		const { channel } = await this.#connectTls(
			derivedFederationEndpoint(peer.identity.listenEndpoint),
			peer.identity,
			this.#options.timeouts?.messageResponseMs ?? MESSAGE_RESPONSE_TIMEOUT_MS,
		);
		try {
			channel.write(message);
			const response = parsePairMessage(await channel.read());
			if (response.kind === "pair_error") throw new Error(`${response.code}: ${response.message}`);
			if (response.kind !== "message_receipt") throw new Error("Expected message_receipt");
			if (
				response.messageId !== message.messageId ||
				response.senderMachineUuid !== this.#identity.machineUuid ||
				response.recipientMachineUuid !== peer.machineUuid ||
				response.to !== to ||
				response.signedAt > Date.now() + 30_000
			) {
				throw new Error("Message receipt binding mismatch");
			}
			if (
				!verifyEnvelope(
					peer.identity.envelopePublicKey,
					DOMAINS.messageReceipt,
					agentMessageReceiptPayload(response),
					response.signature,
				)
			) {
				throw new Error("Invalid message receipt signature");
			}
			// Only a verified, non-failed delivery marks the peer as messaged, so an
			// operator typing here cannot reset a budget a failed send never earned.
			if (response.outcome !== "failed") this.#wakes.sent(machineUuid);
			return response;
		} finally {
			channel.destroy();
		}
	}

	/**
	 * Stream a remote agent's output/transcript over pinned mTLS in signed chunks (<=32 KiB each,
	 * up to 2 MiB total). Gated by `acl.message` + `"message"` capability on both peers.
	 */
	async readRemoteAgent(
		machineUuid: string,
		target: string,
		options: RemoteReadOptions = {},
	): Promise<AgentReadResult> {
		this.#requireStarted();
		expectSafeText(target, "read target", 256);
		const segments = options.segments?.length ? options.segments : undefined;
		if (segments) {
			if (segments.length > 16) throw new Error("Too many JSON path segments");
			for (const segment of segments) expectSafeText(segment, "read segment", 128);
		}
		const peer = this.#store.getActive(machineUuid);
		if (!peer) throw new Error("Unknown active peer");
		if (!peer.identity.capabilities.includes("message")) {
			throw new Error("Peer does not advertise message capability");
		}
		if (!peer.acl.message) throw new Error("Message ACL is disabled for this peer");
		const sentAt = Date.now();
		const requestId = randomBase64Url(16);
		const unsigned: Omit<AgentReadRequest, "signature"> = {
			kind: "agent_read_request",
			requestId,
			senderMachineUuid: this.#identity.machineUuid,
			recipientMachineUuid: peer.machineUuid,
			target,
			...(segments ? { segments } : {}),
			sentAt,
			expiresAt: sentAt + READ_TTL_MS,
		};
		const request: AgentReadRequest = {
			...unsigned,
			signature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.readRequest, unsigned),
		};
		const { channel } = await this.#connectTls(
			derivedFederationEndpoint(peer.identity.listenEndpoint),
			peer.identity,
			this.#options.timeouts?.messageResponseMs ?? MESSAGE_RESPONSE_TIMEOUT_MS,
		);
		try {
			channel.write(request);
			let expectedSeq = 1;
			let totalBytes = 0;
			let contentType = "text/markdown";
			let notes: string[] | undefined;
			const parts: string[] = [];

			for (;;) {
				const frame = parsePairMessage(await channel.read());
				if (frame.kind === "pair_error") throw new Error(`${frame.code}: ${frame.message}`);
				if (frame.kind !== "agent_read_chunk") throw new Error("Expected agent_read_chunk");
				if (
					frame.requestId !== requestId ||
					frame.senderMachineUuid !== peer.machineUuid ||
					frame.recipientMachineUuid !== this.#identity.machineUuid ||
					frame.seq !== expectedSeq ||
					frame.signedAt > Date.now() + 30_000
				) {
					throw new Error("Read chunk binding or sequence mismatch");
				}
				if (
					!verifyEnvelope(
						peer.identity.envelopePublicKey,
						DOMAINS.readChunk,
						agentReadChunkPayload(frame),
						frame.signature,
					)
				) {
					throw new Error("Invalid read chunk signature");
				}
				if (frame.error) {
					throw new Error(frame.error);
				}
				if (frame.seq === 1) {
					if (frame.contentType) contentType = frame.contentType;
					if (frame.notes) notes = frame.notes;
				}
				totalBytes += Buffer.byteLength(frame.chunk, "utf8");
				if (totalBytes > MAX_REMOTE_READ_BYTES) {
					throw new Error(`Remote read exceeded maximum size of ${MAX_REMOTE_READ_BYTES} bytes`);
				}
				parts.push(frame.chunk);
				options.onChunk?.(frame.chunk, frame.seq, frame.done);
				expectedSeq++;
				if (frame.done) {
					channel.end();
					return {
						content: parts.join(""),
						contentType,
						...(notes ? { notes } : {}),
					};
				}
			}
		} finally {
			channel.destroy();
		}
	}

	/**
	 * Request revival of a parked or aborted agent on a paired remote machine.
	 * Strictly gated by `acl.revive` AND the `"revive"` capability on both peers.
	 */
	async reviveRemoteAgent(
		machineUuid: string,
		target: string,
		from: string,
		reason?: string,
	): Promise<AgentReviveReceipt> {
		this.#requireStarted();
		expectSafeText(target, "revive target", 256);
		expectSafeText(from, "revive sender", 256);
		const safeReason = reason?.trim() ? expectSafeText(reason.trim(), "revive reason", 256) : undefined;
		if (!this.#identity.capabilities.includes("revive")) {
			throw new Error("Local identity does not advertise revive capability");
		}
		const peer = this.#store.getActive(machineUuid);
		if (!peer) throw new Error("Unknown active peer");
		if (!peer.identity.capabilities.includes("revive")) {
			throw new Error("Peer does not advertise revive capability");
		}
		if (!peer.acl.revive) throw new Error("Revive ACL is disabled for this peer");
		const sentAt = Date.now();
		const requestId = randomBase64Url(16);
		const unsigned: Omit<AgentReviveRequest, "signature"> = {
			kind: "agent_revive_request",
			requestId,
			senderMachineUuid: this.#identity.machineUuid,
			recipientMachineUuid: peer.machineUuid,
			target,
			from,
			...(safeReason ? { reason: safeReason } : {}),
			sentAt,
			expiresAt: sentAt + REVIVE_TTL_MS,
		};
		const request: AgentReviveRequest = {
			...unsigned,
			signature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.reviveRequest, unsigned),
		};
		const { channel } = await this.#connectTls(
			derivedFederationEndpoint(peer.identity.listenEndpoint),
			peer.identity,
			this.#options.timeouts?.messageResponseMs ?? MESSAGE_RESPONSE_TIMEOUT_MS,
		);
		try {
			channel.write(request);
			const response = parsePairMessage(await channel.read());
			if (response.kind === "pair_error") throw new Error(`${response.code}: ${response.message}`);
			if (response.kind !== "agent_revive_receipt") throw new Error("Expected agent_revive_receipt");
			if (
				response.requestId !== requestId ||
				response.senderMachineUuid !== this.#identity.machineUuid ||
				response.recipientMachineUuid !== peer.machineUuid ||
				response.target !== target ||
				response.signedAt > Date.now() + 30_000
			) {
				throw new Error("Revive receipt binding mismatch");
			}
			if (
				!verifyEnvelope(
					peer.identity.envelopePublicKey,
					DOMAINS.reviveReceipt,
					agentReviveReceiptPayload(response),
					response.signature,
				)
			) {
				throw new Error("Invalid revive receipt signature");
			}
			if (response.outcome !== "failed") this.#wakes.sent(machineUuid);
			channel.end();
			return response;
		} finally {
			channel.destroy();
		}
	}

	async broadcastPresence(): Promise<void> {
		if (!this.#started) return;
		const peers = this.#store.listActive().filter(peer => peer.acl.presence);
		await Promise.allSettled(peers.map(peer => this.#sendPresenceTo(peer)));
	}

	async #sendPresenceTo(peer: ActivePeer): Promise<void> {
		// Mirror the message path: the recipient must allow presence and advertise
		// the presence capability, otherwise nothing is sent.
		if (!peer.acl.presence || !peer.identity.capabilities.includes("presence")) return;
		const endpoint = derivedFederationEndpoint(peer.identity.listenEndpoint);
		const { socket, channel } = await this.#connectTls(endpoint, peer.identity);
		try {
			const presence = await this.#makePresence(peer.machineUuid);
			channel.write(presence);
			await this.#waitForClose(socket, channel);
		} finally {
			channel.destroy();
		}
	}

	async #makeEndpointUpdate(): Promise<EndpointUpdate> {
		const endpointSeq = await this.#store.nextEndpointSeq();
		const sentAt = Date.now();
		const unsigned: Omit<EndpointUpdate, "signature"> = {
			kind: "endpoint_update",
			machineUuid: this.#identity.machineUuid,
			listenEndpoint: this.pairingEndpoint,
			endpointSeq,
			sentAt,
			expiresAt: sentAt + ENDPOINT_UPDATE_TTL_MS,
		};
		return {
			...unsigned,
			signature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.endpointUpdate, unsigned),
		};
	}

	async #sendEndpointUpdateTo(peer: ActivePeer, update: EndpointUpdate): Promise<void> {
		const endpoint = derivedFederationEndpoint(peer.identity.listenEndpoint);
		const { channel } = await this.#connectTls(endpoint, peer.identity);
		try {
			channel.write(update);
			const response = parsePairMessage(await channel.read());
			if (response.kind === "pair_error") throw new Error(`${response.code}: ${response.message}`);
			if (response.kind !== "endpoint_update_ack") throw new Error("Expected endpoint_update_ack");
			if (
				response.machineUuid !== peer.machineUuid ||
				response.peerMachineUuid !== this.#identity.machineUuid ||
				response.listenEndpoint !== update.listenEndpoint ||
				response.endpointSeq !== update.endpointSeq ||
				response.signedAt > Date.now() + 30_000
			) {
				throw new Error("Endpoint update ack binding mismatch");
			}
			if (
				!verifyEnvelope(
					peer.identity.envelopePublicKey,
					DOMAINS.endpointUpdateAck,
					endpointUpdateAckPayload(response),
					response.signature,
				)
			) {
				throw new Error("Invalid endpoint update ack signature");
			}
			channel.end();
		} finally {
			channel.destroy();
		}
	}

	#verifyEndpointUpdate(active: ActivePeer, update: EndpointUpdate): void {
		if (update.machineUuid !== active.machineUuid) throw new Error("Unauthenticated peer");
		assertAdvertisableEndpoint(update.listenEndpoint);
		const now = Date.now();
		if (
			update.expiresAt <= now ||
			update.sentAt > now + 30_000 ||
			update.expiresAt - update.sentAt > ENDPOINT_UPDATE_TTL_MS
		) {
			throw new Error("Endpoint update is expired or has an invalid validity window");
		}
		if (
			!verifyEnvelope(
				active.identity.envelopePublicKey,
				DOMAINS.endpointUpdate,
				endpointUpdatePayload(update),
				update.signature,
			)
		) {
			throw new Error("Invalid endpoint update signature");
		}
	}

	async #makePresence(peerMachineUuid: string): Promise<Presence> {
		const seq = (this.#presenceSeqByPeer.get(peerMachineUuid) ?? 0) + 1;
		this.#presenceSeqByPeer.set(peerMachineUuid, seq);
		const sentAt = Date.now();
		const unsigned: Omit<Presence, "signature"> = {
			kind: "presence",
			machineUuid: this.#identity.machineUuid,
			bootstrapEpoch: this.#store.bootstrapEpoch,
			presenceSeq: seq,
			sentAt,
			expiresAt: sentAt + PRESENCE_TTL_MS,
			agents: (await this.#options.agents?.()) ?? [],
		};
		return {
			...unsigned,
			signature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.presence, unsigned),
		};
	}

	#pendingPairing(pending: PendingPeer): PendingPairing {
		const peer = pendingPeerIdentity(pending);
		return {
			pairingId: pending.pairingId,
			role: pending.role,
			code: pairingCode(pending.transcriptHash),
			peer: { machineUuid: peer.machineUuid, displayName: peer.displayName, listenEndpoint: peer.listenEndpoint },
			createdAt: pending.createdAt,
			expiresAt: pending.expiresAt,
			accepted: pending.accepted !== undefined,
		};
	}

	/** Bounded insertion-ordered memory: the oldest entry goes once the bound is reached. */
	#remember<T>(map: Map<string, T>, key: string, value: T): void {
		map.delete(key);
		map.set(key, value);
		if (map.size > MAX_REMEMBERED_PAIRINGS) {
			const oldest = map.keys().next().value;
			if (oldest !== undefined) map.delete(oldest);
		}
	}

	#recordOutcome(pairingId: string, outcome: PairingOutcome): void {
		this.#remember(this.#outcomes, pairingId, outcome);
	}

	/**
	 * Run a store change that removes these pairings and records their outcomes.
	 * Meanwhile `pairingOutcome` answers `pending` for them, so no caller sees a
	 * pairing as unknown between the store dropping it and its outcome landing.
	 */
	async #settle<T>(pairingIds: readonly string[], change: () => Promise<T>): Promise<T> {
		for (const pairingId of pairingIds) this.#settling.add(pairingId);
		try {
			return await change();
		} finally {
			for (const pairingId of pairingIds) this.#settling.delete(pairingId);
		}
	}

	/** Remove a pending record and record its outcome; false when it was already gone. */
	async #settlePending(pairingId: string, outcome: PairingOutcome): Promise<boolean> {
		return this.#settle([pairingId], async () => {
			const removed = await this.#store.deletePending(pairingId);
			if (removed) this.#recordOutcome(pairingId, outcome);
			return removed;
		});
	}

	/** Record a verified pairing; pairings with the same peer that lose the tie-break become `superseded`. */
	async #createPending(input: {
		pairingId: string;
		transcript: PairTranscript;
		transcriptHash: string;
		role: "initiator" | "responder";
		now?: number;
	}): Promise<CreatedPending> {
		const peerUuid = (input.role === "initiator" ? input.transcript.responder : input.transcript.initiator)
			.machineUuid;
		const rivals = this.#store
			.listPending()
			.filter(pending => pendingPeerIdentity(pending).machineUuid === peerUuid)
			.map(pending => pending.pairingId);
		return this.#settle(rivals, async () => {
			const created = await this.#store.createPending({ ...input, ttlMs: this.#options.timeouts?.pendingMs });
			for (const item of created.superseded) {
				this.#recordOutcome(item.pairingId, { state: "superseded", by: item.by });
			}
			return created;
		});
	}

	async #sweepExpiredPending(): Promise<void> {
		try {
			for (const pending of this.#store.listExpiredPending()) {
				await this.#settlePending(pending.pairingId, { state: "expired" });
			}
		} catch (error) {
			this.#options.logger?.debug?.("Could not remove expired pairings", { error: messageOf(error) });
		}
	}

	#startConfirmLoop(pairingId: string): void {
		if (this.#confirmLoops.has(pairingId)) return;
		this.#confirmLoops.add(pairingId);
		void this.#runConfirmLoop(pairingId)
			.catch(error => {
				this.#options.logger?.warn?.("Pairing confirm loop failed", { error: messageOf(error) });
			})
			.finally(() => this.#confirmLoops.delete(pairingId));
	}

	/**
	 * Initiator side once its operator accepted: send `pair_confirm` until the
	 * responder's operator answers, then run the transport proofs and commits.
	 * Network failures retry until the pending record expires; a refusal from the
	 * peer ends the pairing.
	 */
	async #runConfirmLoop(pairingId: string): Promise<void> {
		const retryMs = this.#options.timeouts?.confirmRetryMs ?? CONFIRM_RETRY_MS;
		while (this.#started) {
			let pending = this.#store.getPending(pairingId);
			if (!pending) {
				if (this.#store.hasExpiredPending(pairingId)) await this.#settlePending(pairingId, { state: "expired" });
				return;
			}
			try {
				if (!pending.remoteConfirmReceived) pending = await this.#sendConfirm(pending);
				const active = await this.#establishTransport(pending);
				this.#recordOutcome(pairingId, { state: "active", machineUuid: active.machineUuid });
				return;
			} catch (error) {
				if (error instanceof PairingError && error.code !== PAIR_ERROR.approvalRequired) {
					// Already gone when a cancel or the local operator settled the outcome first.
					await this.#settlePending(
						pairingId,
						error.code === PAIR_ERROR.rejected
							? { state: "rejected", by: "remote" }
							: { state: "failed", error: error.message },
					);
					return;
				}
				if (!(error instanceof PairingError)) {
					this.#options.logger?.debug?.("Pairing confirm attempt failed; retrying", { error: messageOf(error) });
				}
			}
			await Bun.sleep(retryMs);
		}
	}

	async #sendConfirm(pending: PendingPeer): Promise<PendingPeer> {
		const confirm: PairConfirm = {
			kind: "pair_confirm",
			pairingId: pending.pairingId,
			transcriptHash: pending.transcriptHash,
			initiatorSignature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.initiator, pending.transcript),
		};
		const responder = pending.transcript.responder;
		const response = parsePairMessage(
			await this.#pairingRequest(parseEndpoint(responder.listenEndpoint), confirm, responder.machineUuid),
		);
		if (response.kind === "pair_error") throw remotePairError(response);
		if (
			response.kind !== "pair_confirm_ack" ||
			response.pairingId !== pending.pairingId ||
			!fingerprintsEqual(response.transcriptHash, pending.transcriptHash)
		) {
			throw new Error("Invalid pair_confirm_ack");
		}
		return this.#store.updatePending(pending.pairingId, current => ({
			...current,
			localConfirmSent: true,
			remoteConfirmReceived: true,
		}));
	}

	#remoteAgent(machineUuid: string, agent: PresenceAgent): RemoteAgent {
		return { ...agent, machineUuid, address: `${machineUuid}/${agent.instanceId}` };
	}

	async #handlePairingSocket(socket: Socket): Promise<void> {
		this.#setDeadline(
			socket,
			this.#options.timeouts?.connectMs ?? CONNECT_TIMEOUT_MS,
			"Pairing connection timed out",
		);
		// Lockstep request and response frames: nothing legitimate pipelines on this port.
		const channel = new FrameChannel(socket, {
			maxQueuedFrames: 2,
			closeGraceMs: this.#options.timeouts?.closeGraceMs,
		});
		let pairingId: string | undefined;
		try {
			const message = parsePairMessage(await channel.read());
			pairingId = "pairingId" in message ? message.pairingId : undefined;
			if (message.kind === "pair_start") {
				await this.#handleStart(channel, message);
			} else if (message.kind === "pair_confirm") {
				channel.write(await this.#handleConfirm(message));
			} else if (message.kind === "pair_cancel") {
				channel.write(await this.#handleCancel(message));
			} else {
				channel.write(
					pairError(
						"unexpected_message",
						new Error("Plaintext listener only accepts pair_start, pair_confirm, and pair_cancel"),
						pairingId,
					),
				);
			}
			channel.end();
		} catch (error) {
			try {
				channel.write(pairError("pairing_rejected", error, pairingId));
				channel.end();
			} catch {
				channel.destroy();
			}
		}
	}

	/**
	 * Responder half of the handshake on one connection: answer the commitment
	 * with our nonce, check the revealed nonce against it, and only then record
	 * the pairing and sign the transcript.
	 */
	async #handleStart(channel: FrameChannel, start: PairStart): Promise<void> {
		if (Date.now() >= this.#pairingWindowUntil) throw new PairingError(PAIR_ERROR.closed, "Pairing window is closed");
		const now = Date.now();
		this.#pairingStarts = this.#pairingStarts.filter(timestamp => timestamp > now - 60_000);
		if (this.#pairingStarts.length >= MAX_PAIRING_STARTS_PER_MINUTE)
			throw new Error("Pairing start rate limit exceeded");
		this.#pairingStarts.push(now);
		if (start.initiator.machineUuid === this.#identity.machineUuid)
			throw new Error("Cannot pair a machine with itself");
		assertNoActiveKeyConflict(this.#store.listActive(), start.initiator);
		if (this.#store.hasSeenPairing(start.pairingId)) throw new Error("Pairing ID has already been used");
		const responderNonce = randomBase64Url(16);
		const responder = this.identity;
		channel.write({
			kind: "pair_response",
			pairingId: start.pairingId,
			responderNonce,
			responder,
		} satisfies PairResponse);
		const reveal = parsePairMessage(await channel.read());
		if (reveal.kind !== "pair_reveal" || reveal.pairingId !== start.pairingId)
			throw new Error("Expected pair_reveal");
		const commitment = pairNonceCommitment(start.pairingId, reveal.initiatorNonce, start.initiator);
		if (!fingerprintsEqual(commitment, start.initiatorCommitment)) {
			throw new Error("Pairing reveal does not match its commitment");
		}
		const transcript: PairTranscript = {
			protocol: FEDERATION_PROTOCOL,
			kind: "pair-transcript",
			pairingId: start.pairingId,
			initiatorNonce: reveal.initiatorNonce,
			responderNonce,
			initiator: start.initiator,
			responder,
		};
		const transcriptHash = envelopeFingerprint(transcript);
		// The operator may have cancelled between our response and this reveal; a pairing recorded now would have no session.
		if (Date.now() >= this.#pairingWindowUntil) throw new PairingError(PAIR_ERROR.closed, "Pairing window is closed");
		await this.#createPending({ pairingId: start.pairingId, transcript, transcriptHash, role: "responder" });
		channel.write({
			kind: "pair_reveal_ack",
			pairingId: start.pairingId,
			transcriptHash,
			responderSignature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.responder, transcript),
		} satisfies PairRevealAck);
	}

	async #handleConfirm(confirm: PairConfirm): Promise<PairMessage> {
		const rejected = this.#rejectedHere.get(confirm.pairingId);
		if (rejected !== undefined && fingerprintsEqual(rejected, confirm.transcriptHash)) {
			return pairError(
				PAIR_ERROR.rejected,
				new Error("The other operator rejected this pairing"),
				confirm.pairingId,
			);
		}
		const pending = this.#store.getPending(confirm.pairingId);
		if (!pending || pending.role !== "responder") throw new Error("Unknown responder pairing");
		if (!fingerprintsEqual(confirm.transcriptHash, pending.transcriptHash))
			throw new Error("Confirm transcript hash mismatch");
		if (
			!verifyEnvelope(
				pending.transcript.initiator.envelopePublicKey,
				DOMAINS.initiator,
				pending.transcript,
				confirm.initiatorSignature,
			)
		) {
			throw new Error("Invalid initiator pairing signature");
		}
		if (!pending.accepted) {
			return pairError(
				PAIR_ERROR.approvalRequired,
				new Error("Responder has not accepted this pairing yet"),
				confirm.pairingId,
			);
		}
		await this.#store.updatePending(confirm.pairingId, current => ({
			...current,
			localConfirmSent: true,
			remoteConfirmReceived: true,
		}));
		return {
			kind: "pair_confirm_ack",
			pairingId: confirm.pairingId,
			transcriptHash: pending.transcriptHash,
		};
	}

	/**
	 * The other operator said no: drop our record of the pairing and answer that
	 * it is now rejected. The signature must come from the peer in our own record.
	 */
	async #handleCancel(cancel: PairCancel): Promise<PairMessage> {
		const { signature, ...unsigned } = cancel;
		const cancelled = pairError(PAIR_ERROR.rejected, new Error("Pairing was cancelled"), cancel.pairingId);
		const pending = this.#store.getPending(cancel.pairingId);
		if (pending) {
			if (!fingerprintsEqual(cancel.transcriptHash, pending.transcriptHash))
				throw new Error("Cancel transcript hash mismatch");
			if (!verifyEnvelope(pendingPeerIdentity(pending).envelopePublicKey, DOMAINS.pairCancel, unsigned, signature)) {
				throw new Error("Invalid pairing cancel signature");
			}
			if (await this.#settlePending(cancel.pairingId, { state: "rejected", by: "remote" })) return cancelled;
			// Activation won the lock since the read; the active case below undoes it.
		}
		// The cancel raced our transport handshake and we activated first. The sender
		// signs a cancel only after deleting its own pending record, and activation
		// requires that stored record, so the sender can never activate this pairing:
		// a valid cancel proves it is not paired, and keeping our side would leave us
		// paired with a machine that refuses us.
		const active = this.#store.getActiveByPairing(cancel.pairingId, cancel.transcriptHash);
		if (!active) throw new Error("Unknown or expired pairing");
		if (!verifyEnvelope(active.identity.envelopePublicKey, DOMAINS.pairCancel, unsigned, signature)) {
			throw new Error("Invalid pairing cancel signature");
		}
		const removed = await this.#settle([cancel.pairingId], async () => {
			const peer = await this.#store.removeActiveByPairing(cancel.pairingId, cancel.transcriptHash);
			if (peer) this.#recordOutcome(cancel.pairingId, { state: "rejected", by: "remote" });
			return peer;
		});
		if (!removed) throw new Error("Unknown or expired pairing");
		this.#presenceSeqByPeer.delete(removed.machineUuid);
		this.#emitRosterChange();
		return cancelled;
	}

	async #handleFederationSocket(socket: TLSSocket): Promise<void> {
		// The handshake is done. When the TLS socket is the raw socket itself (Bun), the
		// deadline below replaces the handshake one; when it wraps `_parent` (Node), clear it.
		const raw = (socket as TLSSocket & { _parent?: Socket })._parent;
		if (raw) clearTimeout(this.#deadlines.get(raw));
		this.#setDeadline(
			socket,
			this.#options.timeouts?.connectMs ?? CONNECT_TIMEOUT_MS,
			"Federation connection timed out",
		);
		const channel = new FrameChannel(socket, { closeGraceMs: this.#options.timeouts?.closeGraceMs });
		let pairingId: string | undefined;
		try {
			const message = parsePairMessage(await channel.read());
			// Message, read, and revive handlers may stream or rebuild sessions; give them the full response budget.
			if (
				message.kind === "message" ||
				message.kind === "agent_read_request" ||
				message.kind === "agent_revive_request"
			) {
				this.#setDeadline(
					socket,
					this.#options.timeouts?.messageResponseMs ?? MESSAGE_RESPONSE_TIMEOUT_MS,
					"Federation connection timed out",
				);
			}
			if (message.kind === "pair_transport_challenge") {
				pairingId = message.pairingId;
				await this.#handleTransport(socket, channel, message);
			} else if (message.kind === "presence") {
				await this.#handlePresence(socket, message);
				channel.end();
			} else if (message.kind === "message") {
				await this.#handleAgentMessage(socket, channel, message);
			} else if (message.kind === "agent_read_request") {
				await this.#handleAgentReadRequest(socket, channel, message);
			} else if (message.kind === "agent_revive_request") {
				await this.#handleAgentReviveRequest(socket, channel, message);
			} else if (message.kind === "endpoint_update") {
				await this.#handleEndpointUpdate(socket, channel, message);
			} else if (message.kind === "endpoint_probe") {
				await this.#handleEndpointProbe(socket, channel, message);
			} else {
				channel.write(
					pairError(
						"unexpected_message",
						new Error("Expected transport challenge, presence, message, read, revive, or endpoint frame"),
					),
				);
				channel.end();
			}
		} catch (error) {
			try {
				channel.write(pairError("federation_rejected", error, pairingId));
				channel.end();
			} catch {
				channel.destroy();
			}
		}
	}

	async #handleTransport(
		socket: TLSSocket,
		channel: FrameChannel,
		initiatorChallenge: PairTransportChallenge,
	): Promise<void> {
		if (!socket.getPeerCertificate(true)?.raw) throw new Error("Unauthenticated peer");
		const pending = this.#store.getPending(initiatorChallenge.pairingId);
		if (!pending) {
			// Activation persisted but the initiator never saw our commit: replay the proofs
			// against the stored binding so it can finish, leaving the active record untouched.
			const existing = this.#store.getActiveByPairing(
				initiatorChallenge.pairingId,
				initiatorChallenge.transcriptHash,
			);
			if (!existing) throw new Error("Unauthenticated peer");
			this.#verifyPeerCertificate(socket, existing.identity);
			const binding = { pairingId: initiatorChallenge.pairingId, transcriptHash: existing.transcriptHash };
			const serverCommit = await this.#respondToTransport(
				channel,
				initiatorChallenge,
				existing.identity,
				this.identity,
				binding,
			);
			channel.write(serverCommit);
			await this.#waitForInitiatorEnd(socket);
			channel.end();
			await this.#sendPresenceTo(existing).catch(error => {
				this.#options.logger?.warn?.("Could not send initial presence", { error: messageOf(error) });
			});
			return;
		}
		if (pending.role !== "responder") throw new Error("Unauthenticated peer");
		const initiator = pending.transcript.initiator;
		this.#verifyPeerCertificate(socket, initiator);
		if (!pending.accepted || !pending.remoteConfirmReceived) throw new Error("Pairing is not confirmed and accepted");
		if (!fingerprintsEqual(initiatorChallenge.transcriptHash, pending.transcriptHash)) {
			throw new Error("Transport transcript hash mismatch");
		}
		const serverCommit = await this.#respondToTransport(
			channel,
			initiatorChallenge,
			initiator,
			pending.transcript.responder,
			pending,
		);
		// Persist before committing so the initiator never activates a pairing this side lost.
		const active = await this.#store.activate({ pending, identity: initiator });
		this.#recordOutcome(pending.pairingId, { state: "active", machineUuid: active.machineUuid });
		this.#emitRosterChange();
		channel.write(serverCommit);
		await this.#waitForInitiatorEnd(socket);
		channel.end();
		await this.#sendPresenceTo(active).catch(error => {
			this.#options.logger?.warn?.("Could not send initial presence", { error: messageOf(error) });
		});
	}

	/** Responder half of the mutual transport proofs; returns our commit once the initiator's commit verifies. */
	async #respondToTransport(
		channel: FrameChannel,
		initiatorChallenge: PairTransportChallenge,
		initiator: PairIdentity,
		responder: PairIdentity,
		binding: TransportBinding,
	): Promise<PairCommit> {
		const responderChallenge = transportChallenge();
		channel.write({
			kind: "pair_transport_challenge",
			pairingId: binding.pairingId,
			transcriptHash: binding.transcriptHash,
			challenge: responderChallenge,
		} satisfies PairTransportChallenge);
		const clientProofMessage = parsePairMessage(await channel.read());
		if (clientProofMessage.kind !== "pair_transport_proof") throw new Error("Expected initiator transport proof");
		this.#verifyTransportProof(clientProofMessage, initiator, responderChallenge, binding);
		channel.write(this.#makeTransportProof(responder, initiatorChallenge.challenge, binding));
		const clientCommitMessage = parsePairMessage(await channel.read());
		if (clientCommitMessage.kind !== "pair_commit") throw new Error("Expected initiator commit");
		this.#verifyCommit(clientCommitMessage, initiator, responder, binding);
		return this.#makeCommit(responder, initiator, binding);
	}

	/**
	 * The initiator ends its side only after activating on our commit; presence sent
	 * before then would be refused as coming from an unknown peer. The federation
	 * socket's absolute deadline bounds the wait.
	 */
	async #waitForInitiatorEnd(socket: TLSSocket): Promise<void> {
		if (socket.destroyed || socket.readableEnded) return;
		const ended = Promise.withResolvers<void>();
		socket.once("end", ended.resolve);
		socket.once("close", ended.resolve);
		try {
			await ended.promise;
		} finally {
			socket.off("end", ended.resolve);
			socket.off("close", ended.resolve);
		}
	}

	async #establishTransport(pending: PendingPeer): Promise<ActivePeer> {
		const initiator = pending.transcript.initiator;
		const responder = pending.transcript.responder;
		const endpoint = derivedFederationEndpoint(responder.listenEndpoint);
		const { channel } = await this.#connectTls(endpoint, responder);
		const readResponder = async (): Promise<PairMessage> => {
			const message = parsePairMessage(await channel.read());
			if (message.kind === "pair_error") throw remotePairError(message);
			return message;
		};
		try {
			const initiatorChallenge = transportChallenge();
			channel.write({
				kind: "pair_transport_challenge",
				pairingId: pending.pairingId,
				transcriptHash: pending.transcriptHash,
				challenge: initiatorChallenge,
			} satisfies PairTransportChallenge);
			const responderChallengeMessage = await readResponder();
			if (
				responderChallengeMessage.kind !== "pair_transport_challenge" ||
				responderChallengeMessage.pairingId !== pending.pairingId ||
				!fingerprintsEqual(responderChallengeMessage.transcriptHash, pending.transcriptHash)
			) {
				throw new Error("Invalid responder transport challenge");
			}
			channel.write(this.#makeTransportProof(initiator, responderChallengeMessage.challenge, pending));
			const responderProofMessage = await readResponder();
			if (responderProofMessage.kind !== "pair_transport_proof")
				throw new Error("Expected responder transport proof");
			this.#verifyTransportProof(responderProofMessage, responder, initiatorChallenge, pending);
			pending = await this.#store.updatePending(pending.pairingId, current => ({
				...current,
				transportVerified: true,
			}));
			channel.write(this.#makeCommit(initiator, responder, pending));
			const responderCommitMessage = await readResponder();
			if (responderCommitMessage.kind !== "pair_commit") throw new Error("Expected responder commit");
			this.#verifyCommit(responderCommitMessage, responder, initiator, pending);
			pending = await this.#store.updatePending(pending.pairingId, current => ({
				...current,
				commitReceived: true,
			}));
			const active = await this.#store.activate({ pending, identity: responder });
			this.#emitRosterChange();
			channel.end();
			await this.#sendPresenceTo(active).catch(error => {
				this.#options.logger?.warn?.("Could not send initial presence", { error: messageOf(error) });
			});
			return active;
		} finally {
			channel.destroy();
		}
	}

	#makeTransportProof(identity: PairIdentity, challenge: string, binding: TransportBinding): PairTransportProof {
		const unsigned: Omit<PairTransportProof, "signature"> = {
			kind: "pair_transport_proof",
			pairingId: binding.pairingId,
			transcriptHash: binding.transcriptHash,
			challenge,
			machineUuid: identity.machineUuid,
			transportPublicKeyHash: identity.transportPublicKeyHash,
			transportCertificateHash: identity.transportCertificateHash,
			transportKeyEpoch: identity.transportKeyEpoch,
		};
		return {
			...unsigned,
			signature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.transport, unsigned),
		};
	}

	#verifyTransportProof(
		proof: PairTransportProof,
		expectedIdentity: PairIdentity,
		expectedChallenge: string,
		binding: TransportBinding,
	): void {
		if (
			proof.pairingId !== binding.pairingId ||
			!fingerprintsEqual(proof.transcriptHash, binding.transcriptHash) ||
			proof.challenge !== expectedChallenge ||
			proof.machineUuid !== expectedIdentity.machineUuid ||
			!fingerprintsEqual(proof.transportPublicKeyHash, expectedIdentity.transportPublicKeyHash) ||
			!fingerprintsEqual(proof.transportCertificateHash, expectedIdentity.transportCertificateHash) ||
			proof.transportKeyEpoch !== expectedIdentity.transportKeyEpoch
		) {
			throw new Error("Transport proof binding mismatch");
		}
		if (
			!verifyEnvelope(expectedIdentity.envelopePublicKey, DOMAINS.transport, proofPayload(proof), proof.signature)
		) {
			throw new Error("Invalid transport proof signature");
		}
	}

	#makeCommit(signer: PairIdentity, peer: PairIdentity, binding: TransportBinding): PairCommit {
		const unsigned: Omit<PairCommit, "signature"> = {
			kind: "pair_commit",
			pairingId: binding.pairingId,
			transcriptHash: binding.transcriptHash,
			signerMachineUuid: signer.machineUuid,
			peerMachineUuid: peer.machineUuid,
		};
		return {
			...unsigned,
			signature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.commit, unsigned),
		};
	}

	#verifyCommit(
		commit: PairCommit,
		expectedSigner: PairIdentity,
		expectedPeer: PairIdentity,
		binding: TransportBinding,
	): void {
		if (
			commit.pairingId !== binding.pairingId ||
			!fingerprintsEqual(commit.transcriptHash, binding.transcriptHash) ||
			commit.signerMachineUuid !== expectedSigner.machineUuid ||
			commit.peerMachineUuid !== expectedPeer.machineUuid
		) {
			throw new Error("Commit binding mismatch");
		}
		if (!verifyEnvelope(expectedSigner.envelopePublicKey, DOMAINS.commit, commitPayload(commit), commit.signature)) {
			throw new Error("Invalid commit signature");
		}
	}

	async #handleAgentMessage(socket: TLSSocket, channel: FrameChannel, message: AgentMessage): Promise<void> {
		const active = this.#authenticateActivePeer(socket);
		if (message.senderMachineUuid !== active.machineUuid) throw new Error("Unauthenticated peer");
		if (!active.identity.capabilities.includes("message"))
			throw new Error("Peer does not advertise message capability");
		if (!active.acl.message) throw new Error("Message ACL is disabled for this peer");
		if (message.recipientMachineUuid !== this.#identity.machineUuid)
			throw new Error("Message recipient machine mismatch");
		const now = Date.now();
		if (
			message.expiresAt <= now ||
			message.sentAt > now + 30_000 ||
			message.expiresAt - message.sentAt > MESSAGE_TTL_MS
		) {
			throw new Error("Message is expired or has an invalid validity window");
		}
		if (
			!verifyEnvelope(
				active.identity.envelopePublicKey,
				DOMAINS.message,
				agentMessagePayload(message),
				message.signature,
			)
		) {
			throw new Error("Invalid message signature");
		}
		// Replays must not spend wake budget, and over-budget floods must not fill the replay cache.
		if (this.#store.hasSeenMessage(message.senderMachineUuid, message.messageId, now)) {
			throw new Error("Message replay detected");
		}
		if (!this.#wakes.spend(message.senderMachineUuid)) throw new Error("Message wake budget exhausted for this peer");
		if (!(await this.#store.recordMessage(message.senderMachineUuid, message.messageId, message.expiresAt, now))) {
			throw new Error("Message replay detected");
		}
		let result: MessageDeliveryResult;
		try {
			result = (await this.#options.messageHandler?.({
				messageId: message.messageId,
				senderMachineUuid: message.senderMachineUuid,
				from: message.from,
				to: message.to,
				body: message.body,
				allowRevive: active.acl.revive && active.identity.capabilities.includes("revive"),
			})) ?? { outcome: "failed", error: "No local message handler is configured" };
			if (
				result.outcome !== "injected" &&
				result.outcome !== "woken" &&
				result.outcome !== "revived" &&
				result.outcome !== "failed"
			) {
				result = { outcome: "failed", error: "Local message handler returned an invalid outcome" };
			}
		} catch (error) {
			result = { outcome: "failed", error: messageOf(error) };
		}
		// Handler errors are arbitrary local text; the peer's parser rejects controls and newlines.
		const receiptError = result.error ? sanitizeSafeText(result.error, 512) || "Delivery failed" : undefined;
		const unsigned: Omit<AgentMessageReceipt, "signature"> = {
			kind: "message_receipt",
			messageId: message.messageId,
			senderMachineUuid: message.senderMachineUuid,
			recipientMachineUuid: message.recipientMachineUuid,
			to: message.to,
			outcome: result.outcome,
			...(receiptError ? { error: receiptError } : {}),
			signedAt: Date.now(),
		};
		channel.write({
			...unsigned,
			signature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.messageReceipt, unsigned),
		} satisfies AgentMessageReceipt);
		channel.end();
	}

	async #handleAgentReadRequest(socket: TLSSocket, channel: FrameChannel, request: AgentReadRequest): Promise<void> {
		const active = this.#authenticateActivePeer(socket);
		if (request.senderMachineUuid !== active.machineUuid) throw new Error("Unauthenticated peer");
		if (!active.identity.capabilities.includes("message")) {
			throw new Error("Peer does not advertise message capability");
		}
		if (!active.acl.message) throw new Error("Message ACL is disabled for this peer");
		if (request.recipientMachineUuid !== this.#identity.machineUuid) {
			throw new Error("Read recipient machine mismatch");
		}
		const now = Date.now();
		if (
			request.expiresAt <= now ||
			request.sentAt > now + 30_000 ||
			request.expiresAt - request.sentAt > READ_TTL_MS
		) {
			throw new Error("Read request is expired or has an invalid validity window");
		}
		if (
			!verifyEnvelope(
				active.identity.envelopePublicKey,
				DOMAINS.readRequest,
				agentReadRequestPayload(request),
				request.signature,
			)
		) {
			throw new Error("Invalid read request signature");
		}

		const sendErrorChunk = (errorText: string): void => {
			const safeErr = sanitizeSafeText(errorText, 512) || "Remote read failed";
			const unsigned: Omit<AgentReadChunk, "signature"> = {
				kind: "agent_read_chunk",
				requestId: request.requestId,
				senderMachineUuid: this.#identity.machineUuid,
				recipientMachineUuid: request.senderMachineUuid,
				seq: 1,
				done: true,
				chunk: "",
				error: safeErr,
				signedAt: Date.now(),
			};
			channel.write({
				...unsigned,
				signature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.readChunk, unsigned),
			} satisfies AgentReadChunk);
			channel.end();
		};

		if (!this.#options.readHandler) {
			sendErrorChunk("No local read handler is configured");
			return;
		}
		let result: AgentReadResult;
		try {
			result = await this.#options.readHandler({
				requestId: request.requestId,
				senderMachineUuid: request.senderMachineUuid,
				target: request.target,
				...(request.segments ? { segments: request.segments } : {}),
			});
		} catch (error) {
			sendErrorChunk(messageOf(error));
			return;
		}
		if (Buffer.byteLength(result.content, "utf8") > MAX_REMOTE_READ_BYTES) {
			sendErrorChunk(`Remote output exceeds maximum size of ${MAX_REMOTE_READ_BYTES} bytes`);
			return;
		}
		const safeContentType = sanitizeSafeText(result.contentType || "text/markdown", 128) || "text/markdown";
		const safeNotes = result.notes
			?.map(note => sanitizeSafeText(note, 256))
			.filter(Boolean)
			.slice(0, 16);
		const chunks = sliceUtf8Chunks(result.content, MAX_READ_CHUNK_BYTES);
		for (let index = 0; index < chunks.length; index++) {
			const seq = index + 1;
			const done = index === chunks.length - 1;
			const unsigned: Omit<AgentReadChunk, "signature"> = {
				kind: "agent_read_chunk",
				requestId: request.requestId,
				senderMachineUuid: this.#identity.machineUuid,
				recipientMachineUuid: request.senderMachineUuid,
				seq,
				done,
				...(seq === 1 ? { contentType: safeContentType } : {}),
				...(seq === 1 && safeNotes && safeNotes.length > 0 ? { notes: safeNotes } : {}),
				chunk: chunks[index],
				signedAt: Date.now(),
			};
			channel.write({
				...unsigned,
				signature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.readChunk, unsigned),
			} satisfies AgentReadChunk);
		}
		channel.end();
	}

	async #handleAgentReviveRequest(
		socket: TLSSocket,
		channel: FrameChannel,
		request: AgentReviveRequest,
	): Promise<void> {
		const active = this.#authenticateActivePeer(socket);
		if (request.senderMachineUuid !== active.machineUuid) throw new Error("Unauthenticated peer");
		if (!this.#identity.capabilities.includes("revive") || !active.identity.capabilities.includes("revive")) {
			throw new Error("Revive capability is not enabled on both peers");
		}
		if (!active.acl.revive) throw new Error("Revive ACL is disabled for this peer");
		if (request.recipientMachineUuid !== this.#identity.machineUuid) {
			throw new Error("Revive recipient machine mismatch");
		}
		const now = Date.now();
		if (
			request.expiresAt <= now ||
			request.sentAt > now + 30_000 ||
			request.expiresAt - request.sentAt > REVIVE_TTL_MS
		) {
			throw new Error("Revive request is expired or has an invalid validity window");
		}
		if (
			!verifyEnvelope(
				active.identity.envelopePublicKey,
				DOMAINS.reviveRequest,
				agentReviveRequestPayload(request),
				request.signature,
			)
		) {
			throw new Error("Invalid revive request signature");
		}
		const replayId = `revive:${request.requestId}`;
		if (this.#store.hasSeenMessage(request.senderMachineUuid, replayId, now)) {
			throw new Error("Revive request replay detected");
		}
		if (!this.#wakes.spend(request.senderMachineUuid)) {
			throw new Error("Message wake budget exhausted for this peer");
		}
		if (!(await this.#store.recordMessage(request.senderMachineUuid, replayId, request.expiresAt, now))) {
			throw new Error("Revive request replay detected");
		}

		let result: AgentReviveResult;
		try {
			result = (await this.#options.reviveHandler?.({
				requestId: request.requestId,
				senderMachineUuid: request.senderMachineUuid,
				target: request.target,
				from: request.from,
				...(request.reason ? { reason: request.reason } : {}),
			})) ?? { outcome: "failed", error: "No local revive handler is configured" };
			if (result.outcome !== "revived" && result.outcome !== "already_live" && result.outcome !== "failed") {
				result = { outcome: "failed", error: "Local revive handler returned an invalid outcome" };
			}
		} catch (error) {
			result = { outcome: "failed", error: messageOf(error) };
		}
		const receiptError = result.error ? sanitizeSafeText(result.error, 512) || "Revive failed" : undefined;
		const receiptStatus = result.status ? sanitizeSafeText(result.status, 64) || undefined : undefined;
		const unsigned: Omit<AgentReviveReceipt, "signature"> = {
			kind: "agent_revive_receipt",
			requestId: request.requestId,
			senderMachineUuid: request.senderMachineUuid,
			recipientMachineUuid: request.recipientMachineUuid,
			target: request.target,
			outcome: result.outcome,
			...(receiptStatus ? { status: receiptStatus } : {}),
			...(receiptError ? { error: receiptError } : {}),
			signedAt: Date.now(),
		};
		channel.write({
			...unsigned,
			signature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.reviveReceipt, unsigned),
		} satisfies AgentReviveReceipt);
		channel.end();
	}

	async #handlePresence(socket: TLSSocket, presence: Presence): Promise<void> {
		const active = this.#authenticateActivePeer(socket);
		if (presence.machineUuid !== active.machineUuid) throw new Error("Unauthenticated peer");
		if (!active.identity.capabilities.includes("presence"))
			throw new Error("Peer does not advertise presence capability");
		if (!active.acl.presence) throw new Error("Presence ACL is disabled for this peer");
		const now = Date.now();
		if (
			presence.expiresAt <= now ||
			presence.sentAt > now + 30_000 ||
			presence.expiresAt - presence.sentAt > PRESENCE_TTL_MS
		) {
			throw new Error("Presence is expired or has an invalid validity window");
		}
		if (
			!verifyEnvelope(
				active.identity.envelopePublicKey,
				DOMAINS.presence,
				presencePayload(presence),
				presence.signature,
			)
		) {
			throw new Error("Invalid presence signature");
		}
		if (!(await this.#store.recordPresence(presence.machineUuid, presence.bootstrapEpoch, presence.presenceSeq))) {
			throw new Error("Presence replay detected");
		}
		await this.#store.setLastPresence(presence.machineUuid, presence);
		this.#emitRosterChange();
	}

	async #handleEndpointUpdate(socket: TLSSocket, channel: FrameChannel, update: EndpointUpdate): Promise<void> {
		const active = this.#authenticateActivePeer(socket);
		this.#verifyEndpointUpdate(active, update);
		await this.#store.updateActiveEndpoint(active.machineUuid, update.listenEndpoint, update.endpointSeq);
		this.#directFailedUntilByPeer.delete(active.machineUuid);
		const unsigned: Omit<EndpointUpdateAck, "signature"> = {
			kind: "endpoint_update_ack",
			machineUuid: this.#identity.machineUuid,
			peerMachineUuid: active.machineUuid,
			listenEndpoint: update.listenEndpoint,
			endpointSeq: update.endpointSeq,
			signedAt: Date.now(),
		};
		channel.write({
			...unsigned,
			signature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.endpointUpdateAck, unsigned),
		} satisfies EndpointUpdateAck);
		channel.end();
		this.#emitRosterChange();
	}

	async #handleEndpointProbe(socket: TLSSocket, channel: FrameChannel, probe: EndpointProbe): Promise<void> {
		const active = this.#authenticateActivePeer(socket);
		if (probe.requesterMachineUuid !== active.machineUuid) throw new Error("Unauthenticated peer");
		const update = await this.#makeEndpointUpdate();
		channel.write(update);
		channel.end();
	}

	/** One request and its response on the plaintext pairing port. */
	async #pairingRequest(
		endpoint: Endpoint | undefined,
		message: PairMessage,
		relayTargetUuid?: string,
	): Promise<unknown> {
		const { channel, response } = await this.#openPairingExchange(endpoint, message, relayTargetUuid);
		try {
			channel.end();
			return response;
		} finally {
			channel.destroy();
		}
	}

	/**
	 * Send the first frame on the plaintext pairing port and return its response
	 * with the channel still open, direct first and over the relay when direct
	 * fails before answering. The caller ends or destroys the channel.
	 */
	async #openPairingExchange(
		endpoint: Endpoint | undefined,
		message: PairMessage,
		relayTargetUuid?: string,
	): Promise<{ channel: FrameChannel; response: unknown }> {
		const connectMs = this.#options.timeouts?.connectMs ?? CONNECT_TIMEOUT_MS;
		const skipDirect =
			Boolean(relayTargetUuid && this.#relayClient?.connected) &&
			Date.now() < (this.#directFailedUntilByPeer.get(relayTargetUuid!) ?? 0);
		if (endpoint && !skipDirect) {
			const directMs = this.#relayClient?.connected && relayTargetUuid ? Math.min(connectMs, 1_000) : connectMs;
			const socket = connectTcp({ host: endpoint.host, port: endpoint.port });
			this.#rememberSocket(socket);
			this.#setDeadline(socket, directMs, "Pairing request timed out");
			const channel = new FrameChannel(socket, { closeGraceMs: this.#options.timeouts?.closeGraceMs });
			try {
				await this.#waitForConnect(socket, "connect");
				this.#setDeadline(socket, connectMs, "Pairing request timed out");
				channel.write(message);
				return { channel, response: await channel.read() };
			} catch (directError) {
				channel.destroy();
				if (!this.#relayClient?.connected || !relayTargetUuid) throw directError;
				this.#directFailedUntilByPeer.set(relayTargetUuid, Date.now() + 30_000);
			}
		}

		if (!this.#relayClient?.connected || !relayTargetUuid) {
			throw new Error("Relay pairing requires a connected relay client and target machine UUID");
		}
		const relayedSocket = await this.#relayClient.connectViaRelay(relayTargetUuid, "pairing", connectMs);
		this.#rememberSocket(relayedSocket);
		this.#setDeadline(relayedSocket, connectMs, "Pairing request timed out");
		const channel = new FrameChannel(relayedSocket, { closeGraceMs: this.#options.timeouts?.closeGraceMs });
		try {
			channel.write(message);
			return { channel, response: await channel.read() };
		} catch (error) {
			channel.destroy();
			throw error;
		}
	}

	async #connectTlsOverStream(
		stream: Duplex,
		expectedIdentity: PairIdentity,
		connectMs: number,
		responseTimeoutMs?: number,
	): Promise<{ socket: TLSSocket; channel: FrameChannel }> {
		const socket = connectTls({
			socket: stream as unknown as Socket,
			key: this.#identity.transportPrivateKeyPem,
			cert: this.#identity.transportCertificate,
			rejectUnauthorized: false,
			minVersion: "TLSv1.2",
			servername: "omp-federation",
		});
		this.#rememberSocket(socket);
		this.#setDeadline(socket, connectMs, "Federation connection timed out");
		const channel = new FrameChannel(socket, { closeGraceMs: this.#options.timeouts?.closeGraceMs });
		try {
			await this.#waitForConnect(socket, "secureConnect");
			this.#verifyPeerCertificate(socket, expectedIdentity);
			this.#setDeadline(socket, responseTimeoutMs ?? connectMs, "Federation response timed out");
			return { socket, channel };
		} catch (error) {
			channel.destroy();
			stream.destroy();
			throw error;
		}
	}

	async #connectTls(
		endpoint: Endpoint,
		expectedIdentity: PairIdentity,
		responseTimeoutMs?: number,
	): Promise<{ socket: TLSSocket; channel: FrameChannel }> {
		const connectMs = this.#options.timeouts?.connectMs ?? CONNECT_TIMEOUT_MS;
		const canFallbackWan = Boolean(this.#relayClient?.connected);
		const skipDirect =
			canFallbackWan && Date.now() < (this.#directFailedUntilByPeer.get(expectedIdentity.machineUuid) ?? 0);

		if (!skipDirect) {
			const directConnectMs = canFallbackWan ? Math.min(connectMs, 1_000) : connectMs;
			const socket = connectTls({
				host: endpoint.host,
				port: endpoint.port,
				key: this.#identity.transportPrivateKeyPem,
				cert: this.#identity.transportCertificate,
				rejectUnauthorized: false,
				minVersion: "TLSv1.2",
				servername: "omp-federation",
			});
			this.#rememberSocket(socket);
			this.#setDeadline(socket, directConnectMs, "Federation connection timed out");
			const channel = new FrameChannel(socket, { closeGraceMs: this.#options.timeouts?.closeGraceMs });
			try {
				await this.#waitForConnect(socket, "secureConnect");
				this.#verifyPeerCertificate(socket, expectedIdentity);
				this.#setDeadline(socket, responseTimeoutMs ?? connectMs, "Federation response timed out");
				this.#lastTransportByPeer.set(expectedIdentity.machineUuid, "direct");
				this.#directFailedUntilByPeer.delete(expectedIdentity.machineUuid);
				return { socket, channel };
			} catch (directError) {
				channel.destroy();
				if (!canFallbackWan || !this.#relayClient?.connected) throw directError;
				// Do not fall back on certificate/pinning mismatches against an active server.
				if (directError instanceof Error && /certificate|pin|identity/i.test(directError.message)) {
					throw directError;
				}
				this.#directFailedUntilByPeer.set(expectedIdentity.machineUuid, Date.now() + 30_000);
			}
		}

		if (!this.#relayClient?.connected) {
			throw new Error("Federation relay client disconnected before WAN fallback");
		}
		// WAN cascade: simultaneous UDP NAT hole-punching first, then zero-knowledge byte relay.
		try {
			const udpStream = await this.#relayClient.connectViaHolePunch(expectedIdentity.machineUuid, "federation");
			const conn = await this.#connectTlsOverStream(udpStream, expectedIdentity, connectMs, responseTimeoutMs);
			this.#lastTransportByPeer.set(expectedIdentity.machineUuid, "holepunch");
			return conn;
		} catch (punchError) {
			this.#options.logger?.debug?.("UDP hole-punch failed; falling back to zero-knowledge relay", {
				peer: expectedIdentity.machineUuid,
				error: messageOf(punchError),
			});
		}
		const relaySocket = await this.#relayClient.connectViaRelay(
			expectedIdentity.machineUuid,
			"federation",
			connectMs,
		);
		const conn = await this.#connectTlsOverStream(relaySocket, expectedIdentity, connectMs, responseTimeoutMs);
		this.#lastTransportByPeer.set(expectedIdentity.machineUuid, "relay");
		return conn;
	}

	#verifyPeerCertificate(socket: TLSSocket, expectedIdentity: PairIdentity): void {
		const certificate = socket.getPeerCertificate(true);
		if (!certificate?.raw) throw new Error("Peer did not present a transport certificate");
		let actualCertificateHash: string;
		let actualPublicKeyHash: string;
		try {
			actualCertificateHash = certificateHash(certificate.raw);
			actualPublicKeyHash = certificatePublicKeyHash(certificate.raw);
		} catch (error) {
			throw new Error(`Peer presented a malformed transport certificate (${messageOf(error)})`);
		}
		if (
			!fingerprintsEqual(actualCertificateHash, expectedIdentity.transportCertificateHash) ||
			!fingerprintsEqual(actualPublicKeyHash, expectedIdentity.transportPublicKeyHash)
		) {
			throw new Error("Peer transport certificate is not the certified pairing identity");
		}
	}

	/**
	 * Resolve the active peer pinned to the client certificate, before any claimed
	 * machine UUID is trusted. Every failure is the same error, so unauthenticated
	 * clients cannot probe the roster or its ACLs.
	 */
	#authenticateActivePeer(socket: TLSSocket): ActivePeer {
		const raw = socket.getPeerCertificate(true)?.raw;
		if (!raw) throw new Error("Unauthenticated peer");
		let actualCertificateHash: string;
		let actualPublicKeyHash: string;
		try {
			actualCertificateHash = certificateHash(raw);
			actualPublicKeyHash = certificatePublicKeyHash(raw);
		} catch {
			throw new Error("Unauthenticated peer");
		}
		const active = this.#store
			.listActive()
			.find(
				peer =>
					fingerprintsEqual(actualCertificateHash, peer.identity.transportCertificateHash) &&
					fingerprintsEqual(actualPublicKeyHash, peer.identity.transportPublicKeyHash),
			);
		if (!active) throw new Error("Unauthenticated peer");
		return active;
	}

	/**
	 * Arm or replace an absolute deadline. Unlike `socket.setTimeout`, which is an
	 * idle timer, a peer trickling bytes cannot extend it.
	 */
	#setDeadline(socket: Socket, ms: number, reason: string): void {
		const previous = this.#deadlines.get(socket);
		if (previous) clearTimeout(previous);
		else socket.once("close", () => clearTimeout(this.#deadlines.get(socket)));
		const timer = setTimeout(() => socket.destroy(new Error(reason)), ms);
		timer.unref();
		this.#deadlines.set(socket, timer);
	}

	/**
	 * Count pre-handshake TLS sockets per IP. The raw socket closes exactly once
	 * whether the handshake succeeds, fails, or times out, so the count cannot leak.
	 */
	#trackHandshake(socket: Socket): void {
		const key = socket.remoteAddress ?? "unknown";
		const count = this.#handshakes.get(key) ?? 0;
		if (count >= MAX_TLS_HANDSHAKES_PER_IP) {
			socket.destroy();
			return;
		}
		this.#handshakes.set(key, count + 1);
		socket.once("close", () => {
			const current = this.#handshakes.get(key) ?? 1;
			if (current <= 1) this.#handshakes.delete(key);
			else this.#handshakes.set(key, current - 1);
		});
		this.#setDeadline(socket, this.#options.timeouts?.connectMs ?? CONNECT_TIMEOUT_MS, "TLS handshake timed out");
	}

	#track(socket: Socket, kind: "pairing" | "federation", handler: () => Promise<void>): void {
		const key = socket.remoteAddress ?? "unknown";
		const count = this.#connections.get(key) ?? 0;
		const limit = kind === "pairing" ? MAX_PAIRING_CONNECTIONS_PER_IP : MAX_FEDERATION_CONNECTIONS_PER_IP;
		if (count >= limit) {
			socket.destroy();
			return;
		}
		this.#connections.set(key, count + 1);
		this.#rememberSocket(socket);
		socket.once("close", () => {
			const current = this.#connections.get(key) ?? 1;
			if (current <= 1) this.#connections.delete(key);
			else this.#connections.set(key, current - 1);
		});
		void handler().catch(error => {
			this.#options.logger?.warn?.("Federation connection failed", { kind, error: messageOf(error) });
			socket.destroy();
		});
	}

	#rememberSocket(socket: Socket): void {
		this.#sockets.add(socket);
		socket.once("close", () => this.#sockets.delete(socket));
	}

	async #waitForConnect(socket: Socket, event: "connect" | "secureConnect"): Promise<void> {
		const deferred = Promise.withResolvers<void>();
		const onError = (error: Error): void => {
			cleanup();
			deferred.reject(error);
		};
		const onClose = (): void => {
			cleanup();
			deferred.reject(new Error(`Socket closed before ${event}`));
		};
		const onConnect = (): void => {
			cleanup();
			deferred.resolve();
		};
		const cleanup = (): void => {
			socket.off(event, onConnect);
			socket.off("error", onError);
			socket.off("close", onClose);
		};
		socket.once(event, onConnect);
		socket.once("error", onError);
		socket.once("close", onClose);
		await deferred.promise;
	}

	async #waitForClose(socket: Socket, channel: FrameChannel): Promise<void> {
		const deferred = Promise.withResolvers<void>();
		const timer = setTimeout(() => {
			channel.destroy();
			deferred.resolve();
		}, this.#options.timeouts?.connectMs ?? CONNECT_TIMEOUT_MS);
		timer.unref();
		socket.once("close", () => {
			clearTimeout(timer);
			deferred.resolve();
		});
		channel.end();
		await deferred.promise;
	}

	async #listen(server: Server, endpoint: Endpoint): Promise<void> {
		const deferred = Promise.withResolvers<void>();
		const onError = (error: Error): void => deferred.reject(error);
		server.once("error", onError);
		server.listen(endpoint.port, endpoint.host, () => {
			server.off("error", onError);
			deferred.resolve();
		});
		await deferred.promise;
	}

	#address(server: Server): Endpoint {
		const address = server.address() as AddressInfo | null;
		if (!address || typeof address === "string") throw new Error("Federation listener has no TCP address");
		return { host: address.address, port: address.port };
	}

	async #closeServer(server: Server | undefined): Promise<void> {
		if (!server) return;
		const deferred = Promise.withResolvers<void>();
		server.close(() => deferred.resolve());
		(server as Server & { closeAllConnections?: () => void }).closeAllConnections?.();
		await deferred.promise;
	}

	#requireStarted(): void {
		if (!this.#started) throw new Error("Federation service is not started");
	}
}

/** Small helper for callers that want to show a stable fingerprint without exposing private material. */
export function pairingFingerprint(transcript: PairTranscript): string {
	return domainHash(DOMAINS.fingerprint, transcript);
}
