import { createHash, X509Certificate } from "node:crypto";
import {
	createServer as createTcpServer,
	connect as connectTcp,
	type AddressInfo,
	type Server,
	type Socket,
} from "node:net";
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
	canonicalJson,
	derivedFederationEndpoint,
	DOMAINS,
	fingerprintsEqual,
	formatEndpoint,
	FEDERATION_PROTOCOL,
	MESSAGE_TTL_MS,
	MAX_MESSAGE_BODY_BYTES,
	parseEndpoint,
	parsePairMessage,
	PAIRING_WINDOW_MS,
	PRESENCE_HEARTBEAT_MS,
	PRESENCE_TTL_MS,
	randomBase64Url,
	type AgentMessage,
	type AgentMessageReceipt,
	type Endpoint,
	type PairCommit,
	type PairConfirm,
	type PairIdentity,
	type PairMessage,
	type PairResponse,
	type PairStart,
	type PairTranscript,
	type PairTransportChallenge,
	type PairTransportProof,
	type MessageOutcome,
	type Presence,
	type PresenceAgent,
} from "./protocol";
import { PeerStore, type ActivePeer, type PendingPeer } from "./store";

const CONNECT_TIMEOUT_MS = 10_000;
const MESSAGE_RESPONSE_TIMEOUT_MS = 120_000;
const MAX_PAIRING_CONNECTIONS_PER_IP = 16;
const MAX_FEDERATION_CONNECTIONS_PER_IP = 64;
/** Concurrent pre-handshake TLS sockets per IP; each raw socket closes exactly once. */
export const MAX_TLS_HANDSHAKES_PER_IP = 32;
const MAX_PAIRING_STARTS_PER_MINUTE = 30;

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
}

export interface MessageDeliveryResult {
	outcome: MessageOutcome;
	error?: string;
}

export interface FederationServiceOptions {
	stateDir: string;
	identity: IdentityMaterial;
	agents?: () => PresenceAgent[] | Promise<PresenceAgent[]>;
	/** Local delivery boundary, normally OMP IrcBus. No handler means messages fail closed. */
	messageHandler?: (message: IncomingAgentMessage) => Promise<MessageDeliveryResult>;
	logger?: FederationLogger;
	store?: PeerStore;
}

export interface PendingApproval {
	pairingId: string;
	fingerprint: string;
	role: "initiator" | "responder";
	peer: PairIdentity;
	createdAt: number;
	expiresAt: number;
	approved: boolean;
}

export interface RemoteAgent {
	address: string;
	machineUuid: string;
	instanceId: string;
	agentId: string;
	displayName: string;
	status: string;
	capabilities: PresenceAgent["capabilities"];
}

export interface FederationRoster {
	local: {
		machineUuid: string;
		displayName: string;
		pairingEndpoint: string;
		federationEndpoint: string;
		bootstrapEpoch: number;
	};
	peers: Array<{
		machineUuid: string;
		displayName: string;
		endpoint: string;
		pairedAt: number;
		lastSeenAt?: number;
		online: boolean;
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
	"Pairing start rate limit exceeded",
	"Cannot pair a machine with itself",
	"Pairing ID has already been used",
	"Pairing already exists",
	"Pairing replay cache is full",
	"Unknown or expired pairing",
	"Unknown responder pairing",
	"Responder has not approved this fingerprint",
	"Confirm transcript hash mismatch",
	"Approved fingerprint no longer matches the transcript",
	"Invalid initiator pairing signature",
	"Pairing is not confirmed and approved",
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
	"Peer did not present a transport certificate",
	"Peer transport certificate is not the certified pairing identity",
	"Plaintext listener only accepts pair_start and pair_confirm",
	"Expected transport challenge, presence, or message",
]);

const GENERIC_PAIR_ERROR_MESSAGES: Record<string, string> = {
	pairing_rejected: "Pairing request rejected",
	federation_rejected: "Federation request rejected",
	unexpected_message: "Unexpected message",
	approval_required: "Responder approval required",
};

function pairError(code: string, error: unknown, pairingId?: string): PairMessage {
	const detail = messageOf(error);
	const message = SAFE_PAIR_ERROR_MESSAGES.has(detail)
		? detail
		: (GENERIC_PAIR_ERROR_MESSAGES[code] ?? "Request rejected");
	return {
		kind: "pair_error",
		...(pairingId ? { pairingId } : {}),
		code,
		message: message.slice(0, 512),
	};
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

function certificateHash(certificate: Buffer): string {
	return createHash("sha256").update(certificate).digest("base64url");
}

function certificatePublicKeyHash(certificateDer: Uint8Array): string {
	const certificate = new X509Certificate(Buffer.from(certificateDer));
	const der = certificate.publicKey.export({ type: "spki", format: "der" });
	return createHash("sha256").update(der).digest("base64url");
}

function sameIdentity(left: PairIdentity, right: PairIdentity): boolean {
	return canonicalJson(left) === canonicalJson(right);
}

export class FederationService {
	#options: FederationServiceOptions;
	#identity: IdentityMaterial;
	#store: PeerStore;
	#pairingServer: Server | undefined;
	#federationServer: Server | undefined;
	#pairingEndpoint: Endpoint;
	#federationEndpoint: Endpoint;
	#pairingWindowUntil = 0;
	#presenceTimer: NodeJS.Timeout | undefined;
	#presenceSeqByPeer = new Map<string, number>();
	#sockets = new Set<Socket>();
	#connections = new Map<string, number>();
	#handshakes = new Map<string, number>();
	#pairingStarts: number[] = [];
	#wakes = new WakeBudget<string>();
	#started = false;

	constructor(options: FederationServiceOptions, store: PeerStore) {
		this.#options = options;
		this.#identity = options.identity;
		this.#store = store;
		this.#pairingEndpoint = parseEndpoint(options.identity.listenEndpoint, { allowZero: true });
		// Peers always derive the federation port as pairing port + 1.
		this.#federationEndpoint =
			this.#pairingEndpoint.port === 0
				? { host: this.#pairingEndpoint.host, port: 0 }
				: derivedFederationEndpoint(options.identity.listenEndpoint);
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

	async start(): Promise<void> {
		if (this.#started) return;
		const pairingServer = createTcpServer(socket =>
			this.#track(socket, "pairing", () => this.#handlePairingSocket(socket)),
		);
		const federationServer = createTlsServer(
			{
				key: this.#identity.transportPrivateKeyPem,
				cert: this.#identity.transportCertificate,
				requestCert: true,
				rejectUnauthorized: false,
				minVersion: "TLSv1.2",
			},
			socket => this.#track(socket, "federation", () => this.#handleFederationSocket(socket)),
		);
		federationServer.on("connection", socket => this.#trackHandshake(socket));
		try {
			await this.#listen(pairingServer, this.#pairingEndpoint);
			if (this.#pairingEndpoint.port === 0) {
				const actualPairing = this.#address(pairingServer);
				if (actualPairing.port >= 65_535) throw new Error("Pairing port must leave room for the federation port");
				this.#federationEndpoint = { host: actualPairing.host, port: actualPairing.port + 1 };
			}
			await this.#listen(federationServer, this.#federationEndpoint);
		} catch (error) {
			await this.#closeServer(pairingServer);
			await this.#closeServer(federationServer);
			throw error;
		}
		this.#pairingServer = pairingServer;
		this.#federationServer = federationServer;
		this.#pairingEndpoint = this.#address(pairingServer);
		this.#federationEndpoint = this.#address(federationServer);
		this.#identity = { ...this.#identity, listenEndpoint: formatEndpoint(this.#pairingEndpoint) };
		this.#started = true;
		this.#presenceTimer = setInterval(() => void this.broadcastPresence(), PRESENCE_HEARTBEAT_MS);
		this.#presenceTimer.unref();
		this.#options.logger?.info?.("OMP federation listening", {
			pairingEndpoint: this.pairingEndpoint,
			federationEndpoint: this.federationEndpoint,
		});
	}

	async stop(): Promise<void> {
		this.#started = false;
		if (this.#presenceTimer) clearInterval(this.#presenceTimer);
		this.#presenceTimer = undefined;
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

	listPending(): PendingApproval[] {
		return this.#store.listPending().map(pending => this.#pendingApproval(pending));
	}

	async approve(pairingId: string, expectedFingerprint: string): Promise<PendingApproval> {
		const pending = this.#store.getPending(pairingId);
		if (!pending) throw new Error("Unknown or expired pairing");
		const actual = envelopeFingerprint(pending.transcript);
		if (!fingerprintsEqual(actual, pending.transcriptHash)) throw new Error("Stored transcript hash is invalid");
		if (!fingerprintsEqual(actual, expectedFingerprint))
			throw new Error("Fingerprint does not match the pairing transcript");
		const updated = await this.#store.approvePending(pairingId, actual);
		return this.#pendingApproval(updated);
	}

	/** Start pairing and return the fingerprint for local verification; Confirm is a separate explicit step. */
	async requestPair(endpointText: string): Promise<PendingApproval> {
		this.#requireStarted();
		const endpoint = parseEndpoint(endpointText);
		const pairingId = randomBase64Url(16);
		const initiatorNonce = randomBase64Url(16);
		const start: PairStart = {
			kind: "pair_start",
			pairingId,
			initiatorNonce,
			initiator: this.identity,
		};
		const rawResponse = await this.#pairingRequest(endpoint, start);
		const response = parsePairMessage(rawResponse);
		if (response.kind === "pair_error") throw new Error(`${response.code}: ${response.message}`);
		if (response.kind !== "pair_response") throw new Error("Expected pair_response");
		if (response.pairingId !== pairingId || response.initiatorNonce !== initiatorNonce) {
			throw new Error("Pairing response does not match the request");
		}
		if (!sameIdentity(response.initiator, start.initiator))
			throw new Error("Responder changed the initiator identity");
		const transcript: PairTranscript = {
			protocol: FEDERATION_PROTOCOL,
			kind: "pair-transcript",
			pairingId,
			initiatorNonce,
			responderNonce: response.responderNonce,
			initiator: start.initiator,
			responder: response.responder,
		};
		const fingerprint = envelopeFingerprint(transcript);
		if (!fingerprintsEqual(fingerprint, response.transcriptHash))
			throw new Error("Responder transcript hash mismatch");
		if (
			!verifyEnvelope(
				response.responder.envelopePublicKey,
				DOMAINS.responder,
				transcript,
				response.responderSignature,
			)
		) {
			throw new Error("Invalid responder pairing signature");
		}
		const pending = await this.#store.createPending({
			pairingId,
			transcript,
			transcriptHash: fingerprint,
			role: "initiator",
		});
		return this.#pendingApproval(pending);
	}

	/** Confirm an approved initiator pairing, then perform mutual transport proofs and commits. */
	async confirmPair(pairingId: string): Promise<ActivePeer> {
		this.#requireStarted();
		let pending = this.#store.getPending(pairingId);
		if (!pending || pending.role !== "initiator") throw new Error("Unknown initiator pairing");
		if (!pending.approved || !pending.approvedFingerprint) throw new Error("Pairing has not been approved locally");
		if (!fingerprintsEqual(pending.approvedFingerprint, envelopeFingerprint(pending.transcript))) {
			throw new Error("Approved fingerprint no longer matches the transcript");
		}
		if (!pending.remoteConfirmReceived) {
			const confirm: PairConfirm = {
				kind: "pair_confirm",
				pairingId,
				transcriptHash: pending.transcriptHash,
				initiatorSignature: signEnvelope(
					this.#identity.envelopePrivateKeyPem,
					DOMAINS.initiator,
					pending.transcript,
				),
			};
			const response = parsePairMessage(
				await this.#pairingRequest(parseEndpoint(pending.transcript.responder.listenEndpoint), confirm),
			);
			if (response.kind === "pair_error") throw new Error(`${response.code}: ${response.message}`);
			if (
				response.kind !== "pair_confirm_ack" ||
				response.pairingId !== pairingId ||
				!fingerprintsEqual(response.transcriptHash, pending.transcriptHash)
			) {
				throw new Error("Invalid pair_confirm_ack");
			}
			pending = await this.#store.updatePending(pairingId, current => ({
				...current,
				localConfirmSent: true,
				remoteConfirmReceived: true,
			}));
		}
		return this.#establishTransport(pending);
	}

	getRoster(): FederationRoster {
		const now = Date.now();
		return {
			local: {
				machineUuid: this.#identity.machineUuid,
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
					displayName: peer.identity.displayName,
					endpoint: peer.identity.listenEndpoint,
					pairedAt: peer.pairedAt,
					lastSeenAt: peer.lastSeenAt,
					online,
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
	}

	/** Reset wake budgets for peers this user recently messaged, matching the local mesh. */
	noteUserInput(): void {
		this.#wakes.attended();
	}

	async removePeer(machineUuid: string): Promise<void> {
		await this.#store.removeActive(machineUuid);
		this.#presenceSeqByPeer.delete(machineUuid);
	}

	/** Send one signed agent message and verify the recipient's signed delivery receipt. */
	async sendMessage(machineUuid: string, to: string, from: string, body: string): Promise<AgentMessageReceipt> {
		this.#requireStarted();
		if (typeof to !== "string" || !to || to.length > 256 || typeof from !== "string" || !from || from.length > 256) {
			throw new Error("Invalid message sender or recipient");
		}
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
			MESSAGE_RESPONSE_TIMEOUT_MS,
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

	#pendingApproval(pending: PendingPeer): PendingApproval {
		const peer = pending.role === "initiator" ? pending.transcript.responder : pending.transcript.initiator;
		return {
			pairingId: pending.pairingId,
			fingerprint: envelopeFingerprint(pending.transcript),
			role: pending.role,
			peer,
			createdAt: pending.createdAt,
			expiresAt: pending.expiresAt,
			approved: pending.approved,
		};
	}

	#remoteAgent(machineUuid: string, agent: PresenceAgent): RemoteAgent {
		return { ...agent, machineUuid, address: `${machineUuid}/${agent.instanceId}` };
	}

	async #handlePairingSocket(socket: Socket): Promise<void> {
		socket.setTimeout(CONNECT_TIMEOUT_MS, () => socket.destroy(new Error("Pairing connection timed out")));
		const channel = new FrameChannel(socket);
		let pairingId: string | undefined;
		try {
			const message = parsePairMessage(await channel.read());
			pairingId = "pairingId" in message ? message.pairingId : undefined;
			if (message.kind === "pair_start") {
				const response = await this.#handleStart(message);
				channel.write(response);
			} else if (message.kind === "pair_confirm") {
				const response = await this.#handleConfirm(message);
				channel.write(response);
			} else {
				channel.write(
					pairError(
						"unexpected_message",
						new Error("Plaintext listener only accepts pair_start and pair_confirm"),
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

	async #handleStart(start: PairStart): Promise<PairResponse> {
		if (Date.now() >= this.#pairingWindowUntil) throw new Error("Pairing window is closed");
		const now = Date.now();
		this.#pairingStarts = this.#pairingStarts.filter(timestamp => timestamp > now - 60_000);
		if (this.#pairingStarts.length >= MAX_PAIRING_STARTS_PER_MINUTE)
			throw new Error("Pairing start rate limit exceeded");
		this.#pairingStarts.push(now);
		if (start.initiator.machineUuid === this.#identity.machineUuid)
			throw new Error("Cannot pair a machine with itself");
		const responderNonce = randomBase64Url(16);
		const transcript: PairTranscript = {
			protocol: FEDERATION_PROTOCOL,
			kind: "pair-transcript",
			pairingId: start.pairingId,
			initiatorNonce: start.initiatorNonce,
			responderNonce,
			initiator: start.initiator,
			responder: this.identity,
		};
		const transcriptHash = envelopeFingerprint(transcript);
		await this.#store.createPending({
			pairingId: start.pairingId,
			transcript,
			transcriptHash,
			role: "responder",
			now,
		});
		return {
			kind: "pair_response",
			pairingId: start.pairingId,
			initiatorNonce: start.initiatorNonce,
			responderNonce,
			initiator: start.initiator,
			responder: this.identity,
			transcriptHash,
			responderSignature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.responder, transcript),
		};
	}

	async #handleConfirm(confirm: PairConfirm): Promise<PairMessage> {
		const pending = this.#store.getPending(confirm.pairingId);
		if (!pending || pending.role !== "responder") throw new Error("Unknown responder pairing");
		if (!fingerprintsEqual(confirm.transcriptHash, pending.transcriptHash))
			throw new Error("Confirm transcript hash mismatch");
		if (!pending.approved || !pending.approvedFingerprint) {
			return pairError(
				"approval_required",
				new Error("Responder has not approved this fingerprint"),
				confirm.pairingId,
			);
		}
		if (!fingerprintsEqual(pending.approvedFingerprint, envelopeFingerprint(pending.transcript))) {
			throw new Error("Approved fingerprint no longer matches the transcript");
		}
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

	async #handleFederationSocket(socket: TLSSocket): Promise<void> {
		socket.setTimeout(CONNECT_TIMEOUT_MS, () => socket.destroy(new Error("Federation connection timed out")));
		const channel = new FrameChannel(socket);
		let pairingId: string | undefined;
		try {
			const message = parsePairMessage(await channel.read());
			socket.setTimeout(message.kind === "message" ? MESSAGE_RESPONSE_TIMEOUT_MS : CONNECT_TIMEOUT_MS, () =>
				socket.destroy(new Error("Federation connection timed out")),
			);
			if (message.kind === "pair_transport_challenge") {
				pairingId = message.pairingId;
				await this.#handleTransport(socket, channel, message);
			} else if (message.kind === "presence") {
				await this.#handlePresence(socket, message);
				channel.end();
			} else if (message.kind === "message") {
				await this.#handleAgentMessage(socket, channel, message);
			} else {
				channel.write(
					pairError("unexpected_message", new Error("Expected transport challenge, presence, or message")),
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
		let pending = this.#store.getPending(initiatorChallenge.pairingId);
		if (!pending || pending.role !== "responder") throw new Error("Unknown responder pairing");
		if (!pending.approved || !pending.remoteConfirmReceived) throw new Error("Pairing is not confirmed and approved");
		if (!fingerprintsEqual(initiatorChallenge.transcriptHash, pending.transcriptHash)) {
			throw new Error("Transport transcript hash mismatch");
		}
		const initiator = pending.transcript.initiator;
		const responder = pending.transcript.responder;
		this.#verifyPeerCertificate(socket, initiator);
		const responderChallenge = transportChallenge();
		const challenge: PairTransportChallenge = {
			kind: "pair_transport_challenge",
			pairingId: pending.pairingId,
			transcriptHash: pending.transcriptHash,
			challenge: responderChallenge,
		};
		channel.write(challenge);
		const clientProofMessage = parsePairMessage(await channel.read());
		if (clientProofMessage.kind !== "pair_transport_proof") throw new Error("Expected initiator transport proof");
		this.#verifyTransportProof(clientProofMessage, initiator, responderChallenge, pending);
		pending = await this.#store.updatePending(pending.pairingId, current => ({
			...current,
			transportVerified: true,
		}));
		const serverProof = this.#makeTransportProof(responder, initiatorChallenge.challenge, pending);
		channel.write(serverProof);
		const clientCommitMessage = parsePairMessage(await channel.read());
		if (clientCommitMessage.kind !== "pair_commit") throw new Error("Expected initiator commit");
		this.#verifyCommit(clientCommitMessage, initiator, responder, pending);
		pending = await this.#store.updatePending(pending.pairingId, current => ({ ...current, commitReceived: true }));
		const serverCommit = this.#makeCommit(responder, initiator, pending);
		channel.write(serverCommit);
		const active = await this.#store.activate({ pending, identity: initiator });
		channel.end();
		await this.#sendPresenceTo(active).catch(error => {
			this.#options.logger?.warn?.("Could not send initial presence", { error: messageOf(error) });
		});
	}

	async #establishTransport(pending: PendingPeer): Promise<ActivePeer> {
		const initiator = pending.transcript.initiator;
		const responder = pending.transcript.responder;
		const endpoint = derivedFederationEndpoint(responder.listenEndpoint);
		const { channel } = await this.#connectTls(endpoint, responder);
		try {
			const initiatorChallenge = transportChallenge();
			channel.write({
				kind: "pair_transport_challenge",
				pairingId: pending.pairingId,
				transcriptHash: pending.transcriptHash,
				challenge: initiatorChallenge,
			} satisfies PairTransportChallenge);
			const responderChallengeMessage = parsePairMessage(await channel.read());
			if (
				responderChallengeMessage.kind !== "pair_transport_challenge" ||
				responderChallengeMessage.pairingId !== pending.pairingId ||
				!fingerprintsEqual(responderChallengeMessage.transcriptHash, pending.transcriptHash)
			) {
				throw new Error("Invalid responder transport challenge");
			}
			channel.write(this.#makeTransportProof(initiator, responderChallengeMessage.challenge, pending));
			const responderProofMessage = parsePairMessage(await channel.read());
			if (responderProofMessage.kind !== "pair_transport_proof")
				throw new Error("Expected responder transport proof");
			this.#verifyTransportProof(responderProofMessage, responder, initiatorChallenge, pending);
			pending = await this.#store.updatePending(pending.pairingId, current => ({
				...current,
				transportVerified: true,
			}));
			channel.write(this.#makeCommit(initiator, responder, pending));
			const responderCommitMessage = parsePairMessage(await channel.read());
			if (responderCommitMessage.kind !== "pair_commit") throw new Error("Expected responder commit");
			this.#verifyCommit(responderCommitMessage, responder, initiator, pending);
			pending = await this.#store.updatePending(pending.pairingId, current => ({
				...current,
				commitReceived: true,
			}));
			const active = await this.#store.activate({ pending, identity: responder });
			channel.end();
			await this.#sendPresenceTo(active).catch(error => {
				this.#options.logger?.warn?.("Could not send initial presence", { error: messageOf(error) });
			});
			return active;
		} finally {
			channel.destroy();
		}
	}

	#makeTransportProof(identity: PairIdentity, challenge: string, pending: PendingPeer): PairTransportProof {
		const unsigned: Omit<PairTransportProof, "signature"> = {
			kind: "pair_transport_proof",
			pairingId: pending.pairingId,
			transcriptHash: pending.transcriptHash,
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
		pending: PendingPeer,
	): void {
		if (
			proof.pairingId !== pending.pairingId ||
			!fingerprintsEqual(proof.transcriptHash, pending.transcriptHash) ||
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

	#makeCommit(signer: PairIdentity, peer: PairIdentity, pending: PendingPeer): PairCommit {
		const unsigned: Omit<PairCommit, "signature"> = {
			kind: "pair_commit",
			pairingId: pending.pairingId,
			transcriptHash: pending.transcriptHash,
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
		pending: PendingPeer,
	): void {
		if (
			commit.pairingId !== pending.pairingId ||
			!fingerprintsEqual(commit.transcriptHash, pending.transcriptHash) ||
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
		const active = this.#store.getActive(message.senderMachineUuid);
		if (!active) throw new Error("Unknown active peer");
		if (!active.identity.capabilities.includes("message"))
			throw new Error("Peer does not advertise message capability");
		if (!active.acl.message) throw new Error("Message ACL is disabled for this peer");
		if (message.recipientMachineUuid !== this.#identity.machineUuid)
			throw new Error("Message recipient machine mismatch");
		this.#verifyPeerCertificate(socket, active.identity);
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
		if (!(await this.#store.recordMessage(message.senderMachineUuid, message.messageId, message.expiresAt))) {
			throw new Error("Message replay detected");
		}
		if (!this.#wakes.spend(message.senderMachineUuid)) throw new Error("Message wake budget exhausted for this peer");
		let result: MessageDeliveryResult;
		try {
			result = (await this.#options.messageHandler?.({
				messageId: message.messageId,
				senderMachineUuid: message.senderMachineUuid,
				from: message.from,
				to: message.to,
				body: message.body,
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
			result = { outcome: "failed", error: messageOf(error).slice(0, 512) };
		}
		const unsigned: Omit<AgentMessageReceipt, "signature"> = {
			kind: "message_receipt",
			messageId: message.messageId,
			senderMachineUuid: message.senderMachineUuid,
			recipientMachineUuid: message.recipientMachineUuid,
			to: message.to,
			outcome: result.outcome,
			...(result.error ? { error: result.error.slice(0, 512) } : {}),
			signedAt: Date.now(),
		};
		channel.write({
			...unsigned,
			signature: signEnvelope(this.#identity.envelopePrivateKeyPem, DOMAINS.messageReceipt, unsigned),
		} satisfies AgentMessageReceipt);
		channel.end();
	}

	async #handlePresence(socket: TLSSocket, presence: Presence): Promise<void> {
		const active = this.#store.getActive(presence.machineUuid);
		if (!active) throw new Error("Unknown active peer");
		if (!active.identity.capabilities.includes("presence"))
			throw new Error("Peer does not advertise presence capability");
		if (!active.acl.presence) throw new Error("Presence ACL is disabled for this peer");
		this.#verifyPeerCertificate(socket, active.identity);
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
	}

	async #pairingRequest(endpoint: Endpoint, message: PairMessage): Promise<unknown> {
		const socket = connectTcp({ host: endpoint.host, port: endpoint.port });
		this.#rememberSocket(socket);
		socket.setTimeout(CONNECT_TIMEOUT_MS, () => socket.destroy(new Error("Pairing request timed out")));
		const channel = new FrameChannel(socket);
		try {
			await this.#waitForConnect(socket, "connect");
			channel.write(message);
			const response = await channel.read();
			channel.end();
			return response;
		} finally {
			channel.destroy();
		}
	}

	async #connectTls(
		endpoint: Endpoint,
		expectedIdentity: PairIdentity,
		responseTimeoutMs = CONNECT_TIMEOUT_MS,
	): Promise<{ socket: TLSSocket; channel: FrameChannel }> {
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
		socket.setTimeout(CONNECT_TIMEOUT_MS, () => socket.destroy(new Error("Federation connection timed out")));
		const channel = new FrameChannel(socket);
		try {
			await this.#waitForConnect(socket, "secureConnect");
			this.#verifyPeerCertificate(socket, expectedIdentity);
			socket.setTimeout(responseTimeoutMs, () => socket.destroy(new Error("Federation response timed out")));
			return { socket, channel };
		} catch (error) {
			channel.destroy();
			throw error;
		}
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
		socket.setTimeout(CONNECT_TIMEOUT_MS, () => socket.destroy(new Error("TLS handshake timed out")));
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
		const onConnect = (): void => {
			cleanup();
			deferred.resolve();
		};
		const cleanup = (): void => {
			socket.off(event, onConnect);
			socket.off("error", onError);
		};
		socket.once(event, onConnect);
		socket.once("error", onError);
		await deferred.promise;
	}

	async #waitForClose(socket: Socket, channel: FrameChannel): Promise<void> {
		const deferred = Promise.withResolvers<void>();
		const timer = setTimeout(() => {
			channel.destroy();
			deferred.resolve();
		}, CONNECT_TIMEOUT_MS);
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
