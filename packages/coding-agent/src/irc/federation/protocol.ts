import { createHash, timingSafeEqual } from "node:crypto";

export const FEDERATION_PROTOCOL = "omp-federation/1" as const;
export const MAX_PAIRING_FRAME_BYTES = 64 * 1024;
export const PAIRING_WINDOW_MS = 5 * 60_000;
export const PENDING_TTL_MS = 10 * 60_000;
export const PRESENCE_TTL_MS = 120_000;
export const PRESENCE_HEARTBEAT_MS = 30_000;
export const MESSAGE_TTL_MS = 60_000;
export const READ_TTL_MS = 60_000;
export const REVIVE_TTL_MS = 60_000;
export const ENDPOINT_UPDATE_TTL_MS = 60_000;
export const MAX_MESSAGE_BODY_BYTES = 16 * 1024;
export const MAX_READ_CHUNK_BYTES = 32 * 1024;
export const MAX_REMOTE_READ_BYTES = 2 * 1024 * 1024;
export const TRANSPORT_CHALLENGE_BYTES = 16;

export const DOMAINS = {
	fingerprint: "omp-federation/1:pair-fingerprint\0",
	responder: "omp-federation/1:pair-responder\0",
	initiator: "omp-federation/1:pair-initiator\0",
	transport: "omp-federation/1:pair-transport\0",
	commit: "omp-federation/1:pair-commit\0",
	nonceCommit: "omp-federation/1:pair-nonce-commit\0",
	pairingCode: "omp-federation/1:pair-code\0",
	pairCancel: "omp-federation/1:pair-cancel\0",
	presence: "omp-federation/1:presence\0",
	message: "omp-federation/1:message\0",
	messageReceipt: "omp-federation/1:message-receipt\0",
	readRequest: "omp-federation/1:read-request\0",
	readChunk: "omp-federation/1:read-chunk\0",
	reviveRequest: "omp-federation/1:revive-request\0",
	reviveReceipt: "omp-federation/1:revive-receipt\0",
	endpointUpdate: "omp-federation/1:endpoint-update\0",
	endpointUpdateAck: "omp-federation/1:endpoint-update-ack\0",
	relayRegister: "omp-federation/1:relay-register\0",
	relayBind: "omp-federation/1:relay-bind\0",
} as const;

/** Stable `pair_error` codes a peer or front end branches on; never matched by message text. */
export const PAIR_ERROR = {
	/** The responder's pairing window is not open. */
	closed: "pairing_closed",
	/** The responder's operator has not answered yet. */
	approvalRequired: "approval_required",
	/** The other operator said no or cancelled. */
	rejected: "pair_rejected",
	/** The peer speaks the pre-commitment pairing handshake. */
	version: "pairing_version",
} as const;

export const PAIRING_VERSION_MESSAGE = "Peer uses an older pairing protocol; update omp on both machines";

/** An error whose `code` reaches the peer unchanged in `pair_error`, or that carries the code a peer sent. */
export class PairingError extends Error {
	readonly code: string;

	constructor(code: string, message: string) {
		super(message);
		this.name = "PairingError";
		this.code = code;
	}
}

export type Capability = "presence" | "message" | "revive";

export interface PairIdentity {
	machineUuid: string;
	displayName: string;
	listenEndpoint: string;
	protocolVersion: typeof FEDERATION_PROTOCOL;
	envelopePublicKey: string;
	envelopeKeyEpoch: number;
	transportPublicKey: string;
	transportPublicKeyHash: string;
	transportCertificate: string;
	transportCertificateHash: string;
	transportKeyEpoch: number;
	capabilities: Capability[];
}

export interface PairTranscript {
	protocol: typeof FEDERATION_PROTOCOL;
	kind: "pair-transcript";
	pairingId: string;
	initiatorNonce: string;
	responderNonce: string;
	initiator: PairIdentity;
	responder: PairIdentity;
}

/**
 * Frame 1 of the pairing handshake. The initiator commits to its nonce here and
 * reveals it only after the responder's nonce arrives, so neither side can steer
 * the six-digit code by choosing its nonce last.
 */
export interface PairStart {
	kind: "pair_start";
	pairingId: string;
	initiatorCommitment: string;
	initiator: PairIdentity;
}

/** Frame 2: the responder's nonce, sent before it learns the initiator's. */
export interface PairResponse {
	kind: "pair_response";
	pairingId: string;
	responderNonce: string;
	responder: PairIdentity;
}

/** Frame 3: the initiator's nonce, checked against its commitment. */
export interface PairReveal {
	kind: "pair_reveal";
	pairingId: string;
	initiatorNonce: string;
}

/** Frame 4: the responder's signature over the complete transcript. */
export interface PairRevealAck {
	kind: "pair_reveal_ack";
	pairingId: string;
	transcriptHash: string;
	responderSignature: string;
}

/**
 * One operator said no. Either side sends it, signed with its envelope key; the
 * receiver drops its record of this pairing.
 */
export interface PairCancel {
	kind: "pair_cancel";
	pairingId: string;
	transcriptHash: string;
	signature: string;
}

export interface PairConfirm {
	kind: "pair_confirm";
	pairingId: string;
	transcriptHash: string;
	initiatorSignature: string;
}

export interface PairConfirmAck {
	kind: "pair_confirm_ack";
	pairingId: string;
	transcriptHash: string;
}

export interface PairTransportChallenge {
	kind: "pair_transport_challenge";
	pairingId: string;
	transcriptHash: string;
	challenge: string;
}

export interface PairTransportProof {
	kind: "pair_transport_proof";
	pairingId: string;
	transcriptHash: string;
	challenge: string;
	machineUuid: string;
	transportPublicKeyHash: string;
	transportCertificateHash: string;
	transportKeyEpoch: number;
	signature: string;
}

export interface PairCommit {
	kind: "pair_commit";
	pairingId: string;
	transcriptHash: string;
	signerMachineUuid: string;
	peerMachineUuid: string;
	signature: string;
}

export interface PairError {
	kind: "pair_error";
	pairingId?: string;
	code: string;
	message: string;
}

export interface PresenceAgent {
	instanceId: string;
	agentId: string;
	displayName: string;
	status: string;
	capabilities: Capability[];
	pid?: number;
	project?: string;
	cwd?: string;
	title?: string;
}

export interface Presence {
	kind: "presence";
	machineUuid: string;
	bootstrapEpoch: number;
	presenceSeq: number;
	sentAt: number;
	expiresAt: number;
	agents: PresenceAgent[];
	signature: string;
}

export type MessageOutcome = "injected" | "woken" | "revived" | "failed";

export interface AgentMessage {
	kind: "message";
	messageId: string;
	senderMachineUuid: string;
	recipientMachineUuid: string;
	from: string;
	to: string;
	body: string;
	sentAt: number;
	expiresAt: number;
	signature: string;
}

export interface AgentMessageReceipt {
	kind: "message_receipt";
	messageId: string;
	senderMachineUuid: string;
	recipientMachineUuid: string;
	to: string;
	outcome: MessageOutcome;
	error?: string;
	signedAt: number;
	signature: string;
}

export interface EndpointUpdate {
	kind: "endpoint_update";
	machineUuid: string;
	listenEndpoint: string;
	endpointSeq: number;
	sentAt: number;
	expiresAt: number;
	signature: string;
}

export interface EndpointUpdateAck {
	kind: "endpoint_update_ack";
	machineUuid: string;
	peerMachineUuid: string;
	listenEndpoint: string;
	endpointSeq: number;
	signedAt: number;
	signature: string;
}

export interface EndpointProbe {
	kind: "endpoint_probe";
	requesterMachineUuid: string;
}

export interface AgentReadRequest {
	kind: "agent_read_request";
	requestId: string;
	senderMachineUuid: string;
	recipientMachineUuid: string;
	target: string;
	segments?: string[];
	sentAt: number;
	expiresAt: number;
	signature: string;
}

export interface AgentReadChunk {
	kind: "agent_read_chunk";
	requestId: string;
	senderMachineUuid: string;
	recipientMachineUuid: string;
	seq: number;
	done: boolean;
	contentType?: string;
	notes?: string[];
	chunk: string;
	error?: string;
	signedAt: number;
	signature: string;
}

export type ReviveOutcome = "revived" | "already_live" | "failed";

export interface AgentReviveRequest {
	kind: "agent_revive_request";
	requestId: string;
	senderMachineUuid: string;
	recipientMachineUuid: string;
	target: string;
	from: string;
	reason?: string;
	sentAt: number;
	expiresAt: number;
	signature: string;
}

export interface AgentReviveReceipt {
	kind: "agent_revive_receipt";
	requestId: string;
	senderMachineUuid: string;
	recipientMachineUuid: string;
	target: string;
	outcome: ReviveOutcome;
	status?: string;
	error?: string;
	signedAt: number;
	signature: string;
}

export type PairMessage =
	| PairStart
	| PairResponse
	| PairReveal
	| PairRevealAck
	| PairCancel
	| PairConfirm
	| PairConfirmAck
	| PairTransportChallenge
	| PairTransportProof
	| PairCommit
	| PairError
	| Presence
	| AgentMessage
	| AgentMessageReceipt
	| AgentReadRequest
	| AgentReadChunk
	| AgentReviveRequest
	| AgentReviveReceipt
	| EndpointUpdate
	| EndpointUpdateAck
	| EndpointProbe;

export interface Endpoint {
	host: string;
	port: number;
}

export function parseEndpoint(text: string, options: { allowZero?: boolean } = {}): Endpoint {
	const match = /^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(text.trim());
	if (!match) throw new Error(`Invalid endpoint ${JSON.stringify(text)}; expected host:port or [ipv6]:port`);
	const host = match[1] ?? match[2];
	const port = Number(match[3]);
	const minimum = options.allowZero ? 0 : 1;
	if (!host || !Number.isInteger(port) || port < minimum || port > 65_535) {
		throw new Error(`Invalid endpoint ${JSON.stringify(text)}`);
	}
	return { host, port };
}

export function formatEndpoint(endpoint: Endpoint): string {
	return `${endpoint.host.includes(":") ? `[${endpoint.host}]` : endpoint.host}:${endpoint.port}`;
}

export function derivedFederationEndpoint(listenEndpoint: string): Endpoint {
	const endpoint = parseEndpoint(listenEndpoint);
	if (endpoint.port >= 65_535) throw new Error("Pairing port must leave room for the federation port");
	return { host: endpoint.host, port: endpoint.port + 1 };
}

/** True for bind-any addresses in any spelling (`0`, `0x0`, `::0000`, `::ffff:0.0.0.0`, ...). */
export function isWildcardHost(host: string): boolean {
	const bare = host.trim().replace(/^\[(.*)\]$/, "$1");
	if (bare === "" || bare === "*") return true;
	let hostname: string;
	try {
		// WHATWG URL parsing canonicalizes IPv4 shorthand and every IPv6 spelling.
		hostname = new URL(`http://${bare.includes(":") ? `[${bare}]` : bare}/`).hostname;
	} catch {
		return false;
	}
	return hostname === "0.0.0.0" || hostname === "[::]" || hostname === "[::ffff:0:0]";
}

/** A pairing endpoint a peer can dial: concrete host, nonzero port, room for the derived federation port. */
export function assertAdvertisableEndpoint(text: string): Endpoint {
	const endpoint = parseEndpoint(text, { allowZero: false });
	if (endpoint.port >= 65_535) throw new Error("Pairing port must leave room for the federation port");
	if (isWildcardHost(endpoint.host)) throw new Error("Advertised listenEndpoint must not be a wildcard address");
	return endpoint;
}

/** Deterministic URL-safe machine alias derived from display name (falling back to machine UUID). */
export function machineAliasSlug(displayName: string, machineUuid: string): string {
	const trimmed = displayName.trim().replace(/\.local$/i, "");
	const slug = trimmed
		.toLowerCase()
		.replace(/[^a-z0-9-]+/g, "-")
		.replace(/-+/g, "-")
		.replace(/^-|-$/g, "")
		.slice(0, 32)
		.replace(/-$/g, "");
	if (slug) return slug;
	return (
		machineUuid
			.toLowerCase()
			.replace(/[^a-z0-9]/g, "")
			.slice(0, 8) || "peer"
	);
}

export function randomBase64Url(bytes = 16): string {
	return Buffer.from(crypto.getRandomValues(new Uint8Array(bytes))).toString("base64url");
}

export function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasLoneSurrogate(text: string): boolean {
	for (let index = 0; index < text.length; index++) {
		const code = text.charCodeAt(index);
		if (code >= 0xd800 && code <= 0xdbff) {
			const next = text.charCodeAt(index + 1);
			if (!(next >= 0xdc00 && next <= 0xdfff)) return true;
			index++;
		} else if (code >= 0xdc00 && code <= 0xdfff) {
			return true;
		}
	}
	return false;
}

/** C0/C1 controls, DEL, line/paragraph separators, and bidi overrides that can forge terminal or UI text. */
const CONTROL_OR_BIDI_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u200e\u200f\u061c\u202a-\u202e\u2066-\u2069]/;
const CONTROL_OR_BIDI_GLOBAL_RE = new RegExp(CONTROL_OR_BIDI_RE.source, "g");
const LONE_SURROGATE_GLOBAL_RE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;

export function hasDisallowedControlChars(text: string): boolean {
	return CONTROL_OR_BIDI_RE.test(text);
}

/** Single-line display text from a peer: non-blank, bounded, valid UTF-16, no control or bidi characters. */
export function expectSafeText(value: unknown, field: string, maxLength: number): string {
	if (
		typeof value !== "string" ||
		value.length === 0 ||
		value.length > maxLength ||
		value.trim().length === 0 ||
		hasLoneSurrogate(value) ||
		hasDisallowedControlChars(value)
	) {
		throw new Error(`Invalid ${field}`);
	}
	return value;
}

/** Coerce local text into a value {@link expectSafeText} accepts, or "" when nothing printable is left. */
export function sanitizeSafeText(text: string, maxLength: number): string {
	let result = text.replace(CONTROL_OR_BIDI_GLOBAL_RE, " ").replace(LONE_SURROGATE_GLOBAL_RE, " ").trim();
	if (result.length > maxLength) {
		result = result.slice(0, maxLength);
		const last = result.charCodeAt(result.length - 1);
		// Never split a surrogate pair at the cut.
		if (last >= 0xd800 && last <= 0xdbff) result = result.slice(0, -1);
		result = result.trimEnd();
	}
	return result;
}

function expectKeys(
	value: Record<string, unknown>,
	required: readonly string[],
	optional: readonly string[] = [],
): void {
	const allowed = new Set([...required, ...optional]);
	for (const key of required) {
		if (!Object.hasOwn(value, key)) throw new Error(`Missing field ${key}`);
	}
	for (const key of Object.keys(value)) {
		if (!allowed.has(key)) throw new Error(`Unknown field ${key}`);
	}
}

function expectString(value: unknown, field: string, maxLength = 4096): string {
	if (typeof value !== "string" || value.length === 0 || value.length > maxLength) {
		throw new Error(`Invalid ${field}`);
	}
	return value;
}

function expectChunkText(value: unknown, field: string, maxBytes: number): string {
	if (typeof value !== "string" || hasLoneSurrogate(value)) {
		throw new Error(`Invalid ${field}`);
	}
	if (Buffer.byteLength(value, "utf8") > maxBytes) {
		throw new Error(`${field} exceeds the byte limit`);
	}
	return value;
}

function expectSafeTextArray(value: unknown, field: string, maxItems: number, maxLength: number): string[] {
	if (!Array.isArray(value) || value.length > maxItems) throw new Error(`Invalid ${field}`);
	return value.map(item => expectSafeText(item, field, maxLength));
}

/** Split UTF-8 text into chunks <= `maxBytes` without splitting surrogate pairs or multibyte code points. */
export function sliceUtf8Chunks(text: string, maxBytes = MAX_READ_CHUNK_BYTES): string[] {
	if (maxBytes < 4) throw new Error("Chunk byte limit must be at least 4");
	if (text.length === 0) return [""];
	const chunks: string[] = [];
	let current = "";
	let currentBytes = 0;
	for (const char of text) {
		const charBytes = Buffer.byteLength(char, "utf8");
		if (currentBytes + charBytes > maxBytes && current.length > 0) {
			chunks.push(current);
			current = char;
			currentBytes = charBytes;
		} else {
			current += char;
			currentBytes += charBytes;
		}
	}
	if (current.length > 0 || chunks.length === 0) chunks.push(current);
	return chunks;
}

function expectEpoch(value: unknown, field: string): number {
	if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 1) {
		throw new Error(`Invalid ${field}`);
	}
	return value;
}

function expectBase64Url(value: unknown, field: string, bytes?: number): string {
	const text = expectString(value, field, 8192);
	if (!/^[A-Za-z0-9_-]+$/.test(text)) throw new Error(`Invalid ${field} encoding`);
	const decoded = Buffer.from(text, "base64url");
	if (bytes !== undefined && decoded.length !== bytes) throw new Error(`Invalid ${field} length`);
	if (decoded.toString("base64url") !== text) throw new Error(`Non-canonical ${field} encoding`);
	return text;
}

function expectCapabilities(value: unknown): Capability[] {
	if (!Array.isArray(value) || value.length === 0) throw new Error("Invalid capabilities");
	const capabilities = new Set<Capability>();
	for (const item of value) {
		if (item !== "presence" && item !== "message" && item !== "revive") throw new Error("Invalid capability");
		capabilities.add(item);
	}
	return [...capabilities];
}

export function parsePairIdentity(value: unknown): PairIdentity {
	if (!isRecord(value)) throw new Error("Invalid pair identity");
	expectKeys(value, [
		"machineUuid",
		"displayName",
		"listenEndpoint",
		"protocolVersion",
		"envelopePublicKey",
		"envelopeKeyEpoch",
		"transportPublicKey",
		"transportPublicKeyHash",
		"transportCertificate",
		"transportCertificateHash",
		"transportKeyEpoch",
		"capabilities",
	]);
	if (value.protocolVersion !== FEDERATION_PROTOCOL) throw new Error("Unsupported federation protocol");
	assertAdvertisableEndpoint(expectString(value.listenEndpoint, "listenEndpoint", 512));
	return {
		machineUuid: expectBase64Url(value.machineUuid, "machineUuid", 16),
		displayName: expectSafeText(value.displayName, "displayName", 128),
		listenEndpoint: value.listenEndpoint as string,
		protocolVersion: FEDERATION_PROTOCOL,
		envelopePublicKey: expectBase64Url(value.envelopePublicKey, "envelopePublicKey", 32),
		envelopeKeyEpoch: expectEpoch(value.envelopeKeyEpoch, "envelopeKeyEpoch"),
		transportPublicKey: expectString(value.transportPublicKey, "transportPublicKey", 16_384),
		transportPublicKeyHash: expectBase64Url(value.transportPublicKeyHash, "transportPublicKeyHash", 32),
		transportCertificate: expectString(value.transportCertificate, "transportCertificate", 16_384),
		transportCertificateHash: expectBase64Url(value.transportCertificateHash, "transportCertificateHash", 32),
		transportKeyEpoch: expectEpoch(value.transportKeyEpoch, "transportKeyEpoch"),
		capabilities: expectCapabilities(value.capabilities),
	};
}

export function parseTranscript(value: unknown): PairTranscript {
	if (!isRecord(value)) throw new Error("Invalid pair transcript");
	expectKeys(value, ["protocol", "kind", "pairingId", "initiatorNonce", "responderNonce", "initiator", "responder"]);
	if (value.protocol !== FEDERATION_PROTOCOL || value.kind !== "pair-transcript") {
		throw new Error("Invalid pair transcript domain");
	}
	return {
		protocol: FEDERATION_PROTOCOL,
		kind: "pair-transcript",
		pairingId: expectBase64Url(value.pairingId, "pairingId", 16),
		initiatorNonce: expectBase64Url(value.initiatorNonce, "initiatorNonce", 16),
		responderNonce: expectBase64Url(value.responderNonce, "responderNonce", 16),
		initiator: parsePairIdentity(value.initiator),
		responder: parsePairIdentity(value.responder),
	};
}

export function parsePairMessage(value: unknown): PairMessage {
	if (!isRecord(value) || typeof value.kind !== "string") throw new Error("Invalid pairing frame");
	switch (value.kind) {
		case "pair_start": {
			if (Object.hasOwn(value, "initiatorNonce") && !Object.hasOwn(value, "initiatorCommitment")) {
				throw new PairingError(PAIR_ERROR.version, PAIRING_VERSION_MESSAGE);
			}
			expectKeys(value, ["kind", "pairingId", "initiatorCommitment", "initiator"]);
			return {
				kind: "pair_start",
				pairingId: expectBase64Url(value.pairingId, "pairingId", 16),
				initiatorCommitment: expectBase64Url(value.initiatorCommitment, "initiatorCommitment", 32),
				initiator: parsePairIdentity(value.initiator),
			};
		}
		case "pair_response": {
			expectKeys(value, ["kind", "pairingId", "responderNonce", "responder"]);
			return {
				kind: "pair_response",
				pairingId: expectBase64Url(value.pairingId, "pairingId", 16),
				responderNonce: expectBase64Url(value.responderNonce, "responderNonce", 16),
				responder: parsePairIdentity(value.responder),
			};
		}
		case "pair_reveal": {
			expectKeys(value, ["kind", "pairingId", "initiatorNonce"]);
			return {
				kind: "pair_reveal",
				pairingId: expectBase64Url(value.pairingId, "pairingId", 16),
				initiatorNonce: expectBase64Url(value.initiatorNonce, "initiatorNonce", 16),
			};
		}
		case "pair_reveal_ack": {
			expectKeys(value, ["kind", "pairingId", "transcriptHash", "responderSignature"]);
			return {
				kind: "pair_reveal_ack",
				pairingId: expectBase64Url(value.pairingId, "pairingId", 16),
				transcriptHash: expectBase64Url(value.transcriptHash, "transcriptHash", 32),
				responderSignature: expectBase64Url(value.responderSignature, "responderSignature", 64),
			};
		}
		case "pair_cancel": {
			expectKeys(value, ["kind", "pairingId", "transcriptHash", "signature"]);
			return {
				kind: "pair_cancel",
				pairingId: expectBase64Url(value.pairingId, "pairingId", 16),
				transcriptHash: expectBase64Url(value.transcriptHash, "transcriptHash", 32),
				signature: expectBase64Url(value.signature, "signature", 64),
			};
		}
		case "pair_confirm": {
			expectKeys(value, ["kind", "pairingId", "transcriptHash", "initiatorSignature"]);
			return {
				kind: "pair_confirm",
				pairingId: expectBase64Url(value.pairingId, "pairingId", 16),
				transcriptHash: expectBase64Url(value.transcriptHash, "transcriptHash", 32),
				initiatorSignature: expectBase64Url(value.initiatorSignature, "initiatorSignature", 64),
			};
		}
		case "pair_confirm_ack": {
			expectKeys(value, ["kind", "pairingId", "transcriptHash"]);
			return {
				kind: "pair_confirm_ack",
				pairingId: expectBase64Url(value.pairingId, "pairingId", 16),
				transcriptHash: expectBase64Url(value.transcriptHash, "transcriptHash", 32),
			};
		}
		case "pair_transport_challenge": {
			expectKeys(value, ["kind", "pairingId", "transcriptHash", "challenge"]);
			return {
				kind: "pair_transport_challenge",
				pairingId: expectBase64Url(value.pairingId, "pairingId", 16),
				transcriptHash: expectBase64Url(value.transcriptHash, "transcriptHash", 32),
				challenge: expectBase64Url(value.challenge, "challenge", TRANSPORT_CHALLENGE_BYTES),
			};
		}
		case "pair_transport_proof": {
			expectKeys(value, [
				"kind",
				"pairingId",
				"transcriptHash",
				"challenge",
				"machineUuid",
				"transportPublicKeyHash",
				"transportCertificateHash",
				"transportKeyEpoch",
				"signature",
			]);
			return {
				kind: "pair_transport_proof",
				pairingId: expectBase64Url(value.pairingId, "pairingId", 16),
				transcriptHash: expectBase64Url(value.transcriptHash, "transcriptHash", 32),
				challenge: expectBase64Url(value.challenge, "challenge", TRANSPORT_CHALLENGE_BYTES),
				machineUuid: expectBase64Url(value.machineUuid, "machineUuid", 16),
				transportPublicKeyHash: expectBase64Url(value.transportPublicKeyHash, "transportPublicKeyHash", 32),
				transportCertificateHash: expectBase64Url(value.transportCertificateHash, "transportCertificateHash", 32),
				transportKeyEpoch: expectEpoch(value.transportKeyEpoch, "transportKeyEpoch"),
				signature: expectBase64Url(value.signature, "signature", 64),
			};
		}
		case "pair_commit": {
			expectKeys(value, [
				"kind",
				"pairingId",
				"transcriptHash",
				"signerMachineUuid",
				"peerMachineUuid",
				"signature",
			]);
			return {
				kind: "pair_commit",
				pairingId: expectBase64Url(value.pairingId, "pairingId", 16),
				transcriptHash: expectBase64Url(value.transcriptHash, "transcriptHash", 32),
				signerMachineUuid: expectBase64Url(value.signerMachineUuid, "signerMachineUuid", 16),
				peerMachineUuid: expectBase64Url(value.peerMachineUuid, "peerMachineUuid", 16),
				signature: expectBase64Url(value.signature, "signature", 64),
			};
		}
		case "pair_error": {
			expectKeys(value, ["kind", "code", "message"], ["pairingId"]);
			return {
				kind: "pair_error",
				...(value.pairingId === undefined ? {} : { pairingId: expectBase64Url(value.pairingId, "pairingId", 16) }),
				code: expectSafeText(value.code, "error code", 128),
				message: expectSafeText(value.message, "error message", 512),
			};
		}
		case "presence": {
			expectKeys(value, [
				"kind",
				"machineUuid",
				"bootstrapEpoch",
				"presenceSeq",
				"sentAt",
				"expiresAt",
				"agents",
				"signature",
			]);
			if (!Array.isArray(value.agents) || value.agents.length > 1024) throw new Error("Invalid presence agents");
			const agents = value.agents.map((item): PresenceAgent => {
				if (!isRecord(item)) throw new Error("Invalid presence agent");
				expectKeys(
					item,
					["instanceId", "agentId", "displayName", "status", "capabilities"],
					["pid", "project", "cwd", "title"],
				);
				return {
					instanceId: expectSafeText(item.instanceId, "instanceId", 128),
					agentId: expectSafeText(item.agentId, "agentId", 128),
					displayName: expectSafeText(item.displayName, "displayName", 128),
					status: expectSafeText(item.status, "status", 32),
					capabilities: expectCapabilities(item.capabilities),
					...(item.pid === undefined ? {} : { pid: expectEpoch(item.pid, "pid") }),
					...(item.project === undefined ? {} : { project: expectSafeText(item.project, "project", 512) }),
					...(item.cwd === undefined ? {} : { cwd: expectSafeText(item.cwd, "cwd", 512) }),
					...(item.title === undefined ? {} : { title: expectSafeText(item.title, "title", 256) }),
				};
			});
			const sentAt = expectEpoch(value.sentAt, "sentAt");
			const expiresAt = expectEpoch(value.expiresAt, "expiresAt");
			if (expiresAt <= sentAt) throw new Error("Invalid presence expiry");
			return {
				kind: "presence",
				machineUuid: expectBase64Url(value.machineUuid, "machineUuid", 16),
				bootstrapEpoch: expectEpoch(value.bootstrapEpoch, "bootstrapEpoch"),
				presenceSeq: expectEpoch(value.presenceSeq, "presenceSeq"),
				sentAt,
				expiresAt,
				agents,
				signature: expectBase64Url(value.signature, "signature", 64),
			};
		}
		case "message": {
			expectKeys(value, [
				"kind",
				"messageId",
				"senderMachineUuid",
				"recipientMachineUuid",
				"from",
				"to",
				"body",
				"sentAt",
				"expiresAt",
				"signature",
			]);
			const body = expectString(value.body, "message body", MAX_MESSAGE_BODY_BYTES);
			if (Buffer.byteLength(body) > MAX_MESSAGE_BODY_BYTES) throw new Error("Message body exceeds the byte limit");
			const sentAt = expectEpoch(value.sentAt, "sentAt");
			const expiresAt = expectEpoch(value.expiresAt, "expiresAt");
			if (expiresAt <= sentAt) throw new Error("Invalid message expiry");
			return {
				kind: "message",
				messageId: expectBase64Url(value.messageId, "messageId", 16),
				senderMachineUuid: expectBase64Url(value.senderMachineUuid, "senderMachineUuid", 16),
				recipientMachineUuid: expectBase64Url(value.recipientMachineUuid, "recipientMachineUuid", 16),
				from: expectSafeText(value.from, "message sender", 256),
				to: expectSafeText(value.to, "message recipient", 256),
				body,
				sentAt,
				expiresAt,
				signature: expectBase64Url(value.signature, "signature", 64),
			};
		}
		case "message_receipt": {
			expectKeys(
				value,
				[
					"kind",
					"messageId",
					"senderMachineUuid",
					"recipientMachineUuid",
					"to",
					"outcome",
					"signedAt",
					"signature",
				],
				["error"],
			);
			if (
				value.outcome !== "injected" &&
				value.outcome !== "woken" &&
				value.outcome !== "revived" &&
				value.outcome !== "failed"
			) {
				throw new Error("Invalid message receipt outcome");
			}
			return {
				kind: "message_receipt",
				messageId: expectBase64Url(value.messageId, "messageId", 16),
				senderMachineUuid: expectBase64Url(value.senderMachineUuid, "senderMachineUuid", 16),
				recipientMachineUuid: expectBase64Url(value.recipientMachineUuid, "recipientMachineUuid", 16),
				to: expectSafeText(value.to, "message recipient", 256),
				outcome: value.outcome,
				...(value.error === undefined ? {} : { error: expectSafeText(value.error, "receipt error", 512) }),
				signedAt: expectEpoch(value.signedAt, "signedAt"),
				signature: expectBase64Url(value.signature, "signature", 64),
			};
		}
		case "endpoint_update": {
			expectKeys(value, [
				"kind",
				"machineUuid",
				"listenEndpoint",
				"endpointSeq",
				"sentAt",
				"expiresAt",
				"signature",
			]);
			const listenEndpoint = expectSafeText(value.listenEndpoint, "listenEndpoint", 256);
			assertAdvertisableEndpoint(listenEndpoint);
			const sentAt = expectEpoch(value.sentAt, "sentAt");
			const expiresAt = expectEpoch(value.expiresAt, "expiresAt");
			if (expiresAt <= sentAt) throw new Error("Invalid endpoint update expiry");
			return {
				kind: "endpoint_update",
				machineUuid: expectBase64Url(value.machineUuid, "machineUuid", 16),
				listenEndpoint,
				endpointSeq: expectEpoch(value.endpointSeq, "endpointSeq"),
				sentAt,
				expiresAt,
				signature: expectBase64Url(value.signature, "signature", 64),
			};
		}
		case "endpoint_update_ack": {
			expectKeys(value, [
				"kind",
				"machineUuid",
				"peerMachineUuid",
				"listenEndpoint",
				"endpointSeq",
				"signedAt",
				"signature",
			]);
			const listenEndpoint = expectSafeText(value.listenEndpoint, "listenEndpoint", 256);
			assertAdvertisableEndpoint(listenEndpoint);
			return {
				kind: "endpoint_update_ack",
				machineUuid: expectBase64Url(value.machineUuid, "machineUuid", 16),
				peerMachineUuid: expectBase64Url(value.peerMachineUuid, "peerMachineUuid", 16),
				listenEndpoint,
				endpointSeq: expectEpoch(value.endpointSeq, "endpointSeq"),
				signedAt: expectEpoch(value.signedAt, "signedAt"),
				signature: expectBase64Url(value.signature, "signature", 64),
			};
		}
		case "endpoint_probe": {
			expectKeys(value, ["kind", "requesterMachineUuid"]);
			return {
				kind: "endpoint_probe",
				requesterMachineUuid: expectBase64Url(value.requesterMachineUuid, "requesterMachineUuid", 16),
			};
		}
		case "agent_read_request": {
			expectKeys(
				value,
				[
					"kind",
					"requestId",
					"senderMachineUuid",
					"recipientMachineUuid",
					"target",
					"sentAt",
					"expiresAt",
					"signature",
				],
				["segments"],
			);
			const sentAt = expectEpoch(value.sentAt, "sentAt");
			const expiresAt = expectEpoch(value.expiresAt, "expiresAt");
			if (expiresAt <= sentAt) throw new Error("Invalid read request expiry");
			return {
				kind: "agent_read_request",
				requestId: expectBase64Url(value.requestId, "requestId", 16),
				senderMachineUuid: expectBase64Url(value.senderMachineUuid, "senderMachineUuid", 16),
				recipientMachineUuid: expectBase64Url(value.recipientMachineUuid, "recipientMachineUuid", 16),
				target: expectSafeText(value.target, "read target", 256),
				...(value.segments === undefined
					? {}
					: { segments: expectSafeTextArray(value.segments, "read segments", 16, 128) }),
				sentAt,
				expiresAt,
				signature: expectBase64Url(value.signature, "signature", 64),
			};
		}
		case "agent_read_chunk": {
			expectKeys(
				value,
				[
					"kind",
					"requestId",
					"senderMachineUuid",
					"recipientMachineUuid",
					"seq",
					"done",
					"chunk",
					"signedAt",
					"signature",
				],
				["contentType", "notes", "error"],
			);
			if (typeof value.done !== "boolean") throw new Error("Invalid read chunk done flag");
			return {
				kind: "agent_read_chunk",
				requestId: expectBase64Url(value.requestId, "requestId", 16),
				senderMachineUuid: expectBase64Url(value.senderMachineUuid, "senderMachineUuid", 16),
				recipientMachineUuid: expectBase64Url(value.recipientMachineUuid, "recipientMachineUuid", 16),
				seq: expectEpoch(value.seq, "seq"),
				done: value.done,
				...(value.contentType === undefined
					? {}
					: { contentType: expectSafeText(value.contentType, "contentType", 128) }),
				...(value.notes === undefined ? {} : { notes: expectSafeTextArray(value.notes, "notes", 16, 256) }),
				chunk: expectChunkText(value.chunk, "read chunk", MAX_READ_CHUNK_BYTES),
				...(value.error === undefined ? {} : { error: expectSafeText(value.error, "read error", 512) }),
				signedAt: expectEpoch(value.signedAt, "signedAt"),
				signature: expectBase64Url(value.signature, "signature", 64),
			};
		}
		case "agent_revive_request": {
			expectKeys(
				value,
				[
					"kind",
					"requestId",
					"senderMachineUuid",
					"recipientMachineUuid",
					"target",
					"from",
					"sentAt",
					"expiresAt",
					"signature",
				],
				["reason"],
			);
			const sentAt = expectEpoch(value.sentAt, "sentAt");
			const expiresAt = expectEpoch(value.expiresAt, "expiresAt");
			if (expiresAt <= sentAt) throw new Error("Invalid revive request expiry");
			return {
				kind: "agent_revive_request",
				requestId: expectBase64Url(value.requestId, "requestId", 16),
				senderMachineUuid: expectBase64Url(value.senderMachineUuid, "senderMachineUuid", 16),
				recipientMachineUuid: expectBase64Url(value.recipientMachineUuid, "recipientMachineUuid", 16),
				target: expectSafeText(value.target, "revive target", 256),
				from: expectSafeText(value.from, "revive sender", 256),
				...(value.reason === undefined ? {} : { reason: expectSafeText(value.reason, "revive reason", 256) }),
				sentAt,
				expiresAt,
				signature: expectBase64Url(value.signature, "signature", 64),
			};
		}
		case "agent_revive_receipt": {
			expectKeys(
				value,
				[
					"kind",
					"requestId",
					"senderMachineUuid",
					"recipientMachineUuid",
					"target",
					"outcome",
					"signedAt",
					"signature",
				],
				["status", "error"],
			);
			if (value.outcome !== "revived" && value.outcome !== "already_live" && value.outcome !== "failed") {
				throw new Error("Invalid revive receipt outcome");
			}
			return {
				kind: "agent_revive_receipt",
				requestId: expectBase64Url(value.requestId, "requestId", 16),
				senderMachineUuid: expectBase64Url(value.senderMachineUuid, "senderMachineUuid", 16),
				recipientMachineUuid: expectBase64Url(value.recipientMachineUuid, "recipientMachineUuid", 16),
				target: expectSafeText(value.target, "revive target", 256),
				outcome: value.outcome,
				...(value.status === undefined ? {} : { status: expectSafeText(value.status, "revive status", 64) }),
				...(value.error === undefined ? {} : { error: expectSafeText(value.error, "revive error", 512) }),
				signedAt: expectEpoch(value.signedAt, "signedAt"),
				signature: expectBase64Url(value.signature, "signature", 64),
			};
		}
		default:
			throw new Error(`Unknown pairing frame kind ${value.kind}`);
	}
}

/** Parse strict JSON, rejecting duplicate object keys and non-JSON values. */
export function parseStrictJson(text: string): unknown {
	let index = 0;
	const whitespace = (): void => {
		while (index < text.length && /[\x20\t\r\n]/.test(text[index])) index++;
	};
	const value = (): unknown => {
		whitespace();
		const char = text[index];
		if (char === '"') return string();
		if (char === "{") return object();
		if (char === "[") return array();
		if (text.startsWith("true", index)) {
			index += 4;
			return true;
		}
		if (text.startsWith("false", index)) {
			index += 5;
			return false;
		}
		if (text.startsWith("null", index)) {
			index += 4;
			return null;
		}
		return number();
	};
	const string = (): string => {
		const start = index++;
		let escaped = false;
		while (index < text.length) {
			const code = text.charCodeAt(index);
			if (code < 0x20) throw new Error("Unescaped control character in JSON string");
			const char = text[index++];
			if (escaped) {
				escaped = false;
				continue;
			}
			if (char === "\\") {
				escaped = true;
				continue;
			}
			if (char === '"') {
				const result = JSON.parse(text.slice(start, index)) as string;
				if (hasLoneSurrogate(result)) throw new Error("Lone surrogate in JSON string");
				return result;
			}
		}
		throw new Error("Unterminated JSON string");
	};
	const number = (): number => {
		const match = /^-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?/.exec(text.slice(index));
		if (!match) throw new Error(`Invalid JSON value at offset ${index}`);
		index += match[0].length;
		const result = Number(match[0]);
		if (!Number.isFinite(result)) throw new Error("Non-finite JSON number");
		return result;
	};
	const array = (): unknown[] => {
		index++;
		const result: unknown[] = [];
		whitespace();
		if (text[index] === "]") {
			index++;
			return result;
		}
		for (;;) {
			result.push(value());
			whitespace();
			if (text[index] === "]") {
				index++;
				return result;
			}
			if (text[index++] !== ",") throw new Error("Expected comma in JSON array");
		}
	};
	const object = (): Record<string, unknown> => {
		index++;
		const result: Record<string, unknown> = {};
		const keys = new Set<string>();
		whitespace();
		if (text[index] === "}") {
			index++;
			return result;
		}
		for (;;) {
			whitespace();
			if (text[index] !== '"') throw new Error("Expected JSON object key");
			const key = string();
			if (keys.has(key)) throw new Error(`Duplicate JSON key ${key}`);
			keys.add(key);
			whitespace();
			if (text[index++] !== ":") throw new Error("Expected colon in JSON object");
			Object.defineProperty(result, key, { value: value(), enumerable: true, writable: true, configurable: true });
			whitespace();
			if (text[index] === "}") {
				index++;
				return result;
			}
			if (text[index++] !== ",") throw new Error("Expected comma in JSON object");
		}
	};
	const result = value();
	whitespace();
	if (index !== text.length) throw new Error("Trailing bytes after JSON value");
	return result;
}

function assertJsonValue(value: unknown, seen: Set<object>): void {
	if (typeof value === "string") {
		if (hasLoneSurrogate(value)) throw new Error("Lone surrogate in JSON string");
		return;
	}
	if (value === null || typeof value === "boolean") return;
	if (typeof value === "number") {
		if (!Number.isFinite(value)) throw new Error("Non-finite JSON number");
		return;
	}
	if (typeof value !== "object") throw new Error("Value is not JSON-serializable");
	if (seen.has(value)) throw new Error("Circular JSON value");
	seen.add(value);
	if (Array.isArray(value)) {
		for (const item of value) assertJsonValue(item, seen);
	} else {
		for (const [key, item] of Object.entries(value)) {
			if (typeof key !== "string" || hasLoneSurrogate(key)) throw new Error("Invalid JSON object key");
			assertJsonValue(item, seen);
		}
	}
	seen.delete(value);
}

/** RFC 8785-style canonical JSON for the restricted protocol value model. */
export function canonicalJson(value: unknown): string {
	assertJsonValue(value, new Set());
	if (value === null) return "null";
	if (typeof value === "string") return JSON.stringify(value);
	if (typeof value === "number" || typeof value === "boolean") return JSON.stringify(value);
	if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
	const record = value as Record<string, unknown>;
	return `{${Object.keys(record)
		.sort()
		.map(key => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
		.join(",")}}`;
}

export function decodeFingerprint(text: string): Buffer {
	const decoded = Buffer.from(text, "base64url");
	if (decoded.length !== 32 || decoded.toString("base64url") !== text) {
		throw new Error("Fingerprint must be a canonical base64url SHA-256 value");
	}
	return decoded;
}

export function fingerprintsEqual(left: string, right: string): boolean {
	const a = decodeFingerprint(left);
	const b = decodeFingerprint(right);
	return timingSafeEqual(a, b);
}

/** SHA-256 of the initiator's nonce bound to the pairing ID and the initiator identity. */
export function pairNonceCommitment(pairingId: string, initiatorNonce: string, initiator: PairIdentity): string {
	return createHash("sha256")
		.update(DOMAINS.nonceCommit)
		.update(canonicalJson({ pairingId, initiatorNonce, initiator }))
		.digest("base64url");
}

/** The six digits both operators compare: SHA-256 over a code domain and the transcript hash, mod 10^6. */
export function pairingCode(transcriptHash: string): string {
	const digest = createHash("sha256").update(DOMAINS.pairingCode).update(decodeFingerprint(transcriptHash)).digest();
	return String(digest.readUInt32BE(0) % 1_000_000).padStart(6, "0");
}
